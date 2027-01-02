"""The live search on a real Wazuh indexer, compared with a search in memory over the same alerts.

Start the indexer with deploy/wazuh/test-indexer/start.sh, and set WAZUH_TEST_INDEXER to the path
of its connection.json. Every search covers all alert indexes, so a test that needs other alerts
adds an index of its own and removes it again.
"""

import asyncio
import json
import logging
import os
import secrets
import subprocess
from collections.abc import AsyncIterator, Iterable, Iterator, Mapping
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from fake_retriever import FakeRetriever
from wazuh_indexer import (
    INDEX_START,
    OTHER_TEAM,
    OWN_TEAM,
    WazuhIndexer,
    keep_odd_alerts,
    open_test_indexer,
)
from wazuh_samples import ALERTS, RAW_ALERTS, SAMPLES_FOLDER, map_alert

from knowledge_platform.core import (
    FieldType,
    Record,
    RecordQuery,
    RetrievalError,
    Retriever,
    SavedItem,
    SourceRef,
    SourceState,
    TemporaryRetrievalError,
)
from knowledge_platform.packs.wazuh import AlertSearch
from knowledge_platform.packs.wazuh.alert_search import MAX_FETCHED_IDS, FetchedAlert

pytestmark = [pytest.mark.anyio, pytest.mark.wazuh_indexer]

BUILDING_ALERTS = [
    alert
    for path in sorted((SAMPLES_FOLDER / "test-alerts" / "building" / "alerts").glob("*.json"))
    for alert in json.loads(path.read_text(encoding="utf-8"))
]
HOSTILE = ['a"b', "a*", "a?", "a\\b", "a/b", "[a-z]", "a{2}", ".*", "(a|b)", "~a", "é", " ", ""]
ODD_PATHS = [
    "systemd",
    "/systemd",
    "/etc/systemd/",
    "/etc/systemd/system/a.service",
    "/etc/xsystemd/a",
    "/etc/systemdx/a",
    "/etc/Systemd/a",
    "/etc/systemd/a\nb",
    "/etc\nx/systemd/a",
]
AT_ONCE = 8
SETUP_SCRIPT = Path(__file__).parents[1] / "deploy" / "wazuh" / "add-limited-user.sh"


def _changed(alert: Mapping, number: int, **parts: Mapping[str, object]) -> dict:
    """A copy with an id of its own and other values. All of them happen at the same time."""
    copy = deepcopy(dict(alert))
    # Of three lengths, so that the order as text differs from the order as a number.
    copy["id"] = f"1790000000.{10 ** (number % 3) * 9 + number}"
    copy["timestamp"] = "2026-11-01T00:00:00.123+0000"
    for name, values in parts.items():
        copy[name] = copy.get(name, {}) | values
    return copy


def _with_rule(rule_id: str) -> dict:
    return next(alert for alert in RAW_ALERTS if alert["rule"]["id"] == rule_id)


def _odd_alerts() -> list[dict]:
    """Alerts that can be read, with values that a query language could take as commands."""
    parts = [("5710", {"data": {"srcuser": text, "dstuser": "root"}}) for text in HOSTILE]
    parts += [("5760", {"data": {"srcuser": "root", "dstuser": text}}) for text in HOSTILE]
    parts += [("554", {"syscheck": {"path": path}}) for path in ODD_PATHS]
    parts += [
        ("5760", {"data": {"srcip": address}})
        for address in ("2001:db8::1", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:DB8::1")
    ]
    return [
        _changed(_with_rule(rule), number, **changes)
        for number, (rule, changes) in enumerate(parts)
    ]


def _with_teams(alerts: Iterable[dict]) -> list[dict]:
    """Alerts in turn for both teams. The first has no team."""
    labelled = []
    for number, alert in enumerate(alerts):
        labels = {"labels": {"team": (OWN_TEAM, OTHER_TEAM)[number % 2]}} if number else {}
        labelled.append(alert | {"agent": alert["agent"] | labels})
    return labelled


STORED = _with_teams([*RAW_ALERTS, *BUILDING_ALERTS, *_odd_alerts()])
WITHOUT_TEAM, *_ = STORED


def _team(alert: Mapping) -> str | None:
    return alert["agent"].get("labels", {}).get("team")


def _in_order(alerts: Iterable[dict]) -> list[Record]:
    """Oldest first. Alerts with the same time are in the order of their id as a number."""
    records = [map_alert(alert) for alert in alerts]
    return sorted(
        records,
        key=lambda item: (item.occurred_at, len(item.ref.source_id), item.ref.source_id),
    )


RECORDS = _in_order(STORED)
OWN_RECORDS = _in_order(alert for alert in STORED if _team(alert) == OWN_TEAM)
SOURCE_HASHES = {
    map_alert(alert).ref: sha256(json.dumps(alert, sort_keys=True).encode()).digest()
    for alert in STORED
}
EXPECTED = {
    "everything": FakeRetriever(ALERTS.field_list, RECORDS, SOURCE_HASHES),
    "limited": FakeRetriever(ALERTS.field_list, OWN_RECORDS, SOURCE_HASHES),
}


@pytest.fixture(scope="module")
def wazuh() -> WazuhIndexer:
    indexer = open_test_indexer()
    indexer.wait_until_ready()
    indexer.remove_all_alerts()
    indexer.reset_pipeline()
    # As in the lab, so that these tests search the same kind of index.
    rules = keep_odd_alerts(indexer)
    assert rules.returncode == 0, rules.stderr
    indexer.load(
        (INDEX_START + alert["timestamp"][:10].replace("-", "."), alert) for alert in STORED
    )
    return indexer


@pytest.fixture
async def live(wazuh: WazuhIndexer) -> AsyncIterator[dict[str, AlertSearch]]:
    """The live search of each user that may read alerts."""
    connections = {user: wazuh.connect(user)[0] for user in EXPECTED}
    try:
        yield {user: AlertSearch(connection) for user, connection in connections.items()}
    finally:
        for connection in connections.values():
            await connection.aclose()


def make_query(*filters: tuple[str, str, object], **changes: object) -> RecordQuery:
    values = {"access_labels": ["soc"], "source": "wazuh", "limit": 100}
    items = [{"field": name, "operator": how, "value": value} for name, how, value in filters]
    return RecordQuery.model_validate(values | {"filters": items} | changes)


async def ask(retriever: Retriever, query: RecordQuery) -> tuple[object, int]:
    return await retriever.search_records(query), await retriever.count_records(query)


async def compare(live: Mapping[str, AlertSearch], queries: Iterable[RecordQuery]) -> int:
    """Check that both sides give the same records, order, `has_more` and count, for each user.

    Returns how many answers held an alert, so that a test cannot pass on empty answers alone.
    """
    turn = asyncio.Semaphore(AT_ONCE)

    async def one(user: str, query: RecordQuery) -> bool:
        async with turn:
            found = await ask(live[user], query)
        wanted = await ask(EXPECTED[user], query)
        assert found == wanted, f"{user}: {query.model_dump()}"
        return bool(found[1])

    return sum(await asyncio.gather(*(one(user, query) for user in live for query in queries)))


def _filters_for(name: str, field_type: FieldType) -> list[tuple[str, str, object]]:
    """Every value that the alerts have in this field, with every operator that fits."""
    found = [record.fields[name] for record in RECORDS if name in record.fields]
    if field_type is FieldType.TEXT_LIST:
        values = sorted({item for value in found for item in value})
        return [(name, "contains", value) for value in [*values, "nothing has this"]]
    values = sorted(set(found))
    if field_type is FieldType.INTEGER:
        numbers = [*values, min(values) - 1, max(values) + 1, 2**63 - 1, -(2**63)]
        return [
            (name, how, value) for value in numbers for how in ("equals", "at_least", "at_most")
        ]
    missing = "192.0.2.254" if field_type is FieldType.IP else "nothing has this"
    pairs = [[one, other] for one, other in zip(values, [*values[1:], missing], strict=True)]
    return [(name, "equals", value) for value in [*values, missing]] + [
        (name, "any_of", value) for value in [*pairs, values[:100]]
    ]


@pytest.mark.parametrize("spec", ALERTS.field_list.filterable, ids=lambda spec: spec.name)
async def test_every_value_of_each_field_gives_the_same_answer(
    live: dict[str, AlertSearch], spec: object
) -> None:
    queries = [make_query(item) for item in _filters_for(spec.name, spec.type)]

    assert await compare(live, queries) >= 2


@pytest.mark.parametrize("oldest_first", [False, True])
async def test_order_and_every_limit(live: dict[str, AlertSearch], oldest_first: bool) -> None:
    # The odd alerts all happened at the same time, so only their ids give the order.
    start = datetime(2026, 11, 1, tzinfo=UTC)
    at_one_time = {"occurred_from": start, "occurred_before": start + timedelta(days=1)}
    matching = len(HOSTILE) * 2 + len(ODD_PATHS) + 3
    queries = [
        make_query(oldest_first=oldest_first, limit=limit, **at_one_time)
        for limit in range(1, matching + 2)
    ]
    queries += [make_query(oldest_first=oldest_first, limit=limit) for limit in (1, 50, 99, 100)]

    assert await compare(live, queries) == 2 * len(queries)


async def test_time_ranges_to_the_microsecond(live: dict[str, AlertSearch]) -> None:
    step = timedelta(microseconds=1)
    moments = sorted({record.occurred_at for record in RECORDS})[::12]
    limits = [moment + change for moment in moments for change in (-step, timedelta(0), step)]
    queries = [
        make_query(**{side: limit})
        for limit in limits
        for side in ("occurred_from", "occurred_before")
    ]
    queries += [
        make_query(occurred_from=moment, occurred_before=moment + change)
        for moment in moments
        for change in (step, timedelta(milliseconds=1), timedelta(hours=1))
    ]

    assert await compare(live, queries) > len(queries)


def _checklist(record: Record) -> Iterator[RecordQuery]:
    """The searches that checks 1 to 6 of docs/architecture.md need for one alert."""
    time, fields = record.occurred_at, record.fields
    month = {"occurred_from": time - timedelta(days=30), "occurred_before": time}
    after = {"occurred_from": time, "occurred_before": time + timedelta(minutes=60)}
    before = {"occurred_from": time - timedelta(minutes=60), "occurred_before": time}
    machine = ("machine", "equals", fields["machine"])
    if fields.get("activity") == "administrator_command" and "acting_account" in fields:
        person = ("acting_account", "equals", fields["acting_account"])
        yield make_query(("activity", "equals", "administrator_command"), person, **month)
    yield make_query(machine, **before)
    yield make_query(machine, oldest_first=True, **after)
    changes = ["account_created", "file_changed", "file_added", "service_added"]
    yield make_query(machine, ("activity", "any_of", changes), oldest_first=True, **after)
    if "account" in fields:
        yield make_query(machine, ("account", "equals", fields["account"]), **month)
    if "source_ip" in fields:
        address = ("source_ip", "equals", fields["source_ip"])
        yield make_query(address, **month)
        yield make_query(
            address,
            ("activity", "equals", "login_succeeded"),
            occurred_from=time,
            oldest_first=True,
        )


async def test_the_searches_of_the_checklist(live: dict[str, AlertSearch]) -> None:
    # Every tenth alert can miss all commands, and they have a search of their own.
    commands = [item for item in RECORDS if item.fields.get("activity") == "administrator_command"]
    queries = [query for record in (*RECORDS[::10], *commands) for query in _checklist(record)]

    assert await compare(live, queries) > len(queries) / 2


async def test_the_largest_search_that_is_allowed(live: dict[str, AlertSearch]) -> None:
    names = [spec.name for spec in ALERTS.field_list.filterable if spec.type is FieldType.TEXT]
    values = {
        name: sorted({record.fields[name] for record in RECORDS if name in record.fields})[:50]
        for name in names
    }
    filters = [
        (name, "any_of", [*values[name], *(f"{number} {turn}" for number in range(100))][:100])
        for turn in range(20)
        for name in [("rule_id", "activity", "machine", "account")[turn % 4]]
    ]

    assert await compare(live, [make_query(*filters)]) == 2


async def test_only_the_fixed_search_is_sent(wazuh: WazuhIndexer) -> None:
    indexer, recorder = wazuh.connect(recorded=True)
    async with indexer:
        await ask(AlertSearch(indexer), make_query(("account", "equals", '"}},"suggest":{"a')))

    assert len(recorder.requests) == 2
    for request in recorder.requests:
        body = json.loads(request.content)
        assert (request.method, request.url.path) == ("POST", "/wazuh-alerts-*/_search")
        assert dict(request.url.params) == {
            "ignore_unavailable": "false",
            "allow_no_indices": "false",
            "expand_wildcards": "open,closed",
            "allow_partial_search_results": "false",
        }
        assert set(body) <= {"query", "sort", "size", "track_total_hits", "timeout"}


# What a person may see


async def test_a_limited_user_gets_exactly_their_own_alerts(live: dict[str, AlertSearch]) -> None:
    own = {alert["id"] for alert in STORED if _team(alert) == OWN_TEAM}
    everyone = {alert["id"] for alert in STORED}
    moments = sorted({record.occurred_at for record in RECORDS})
    # Parts that are small enough for one answer.
    starts = moments[::20]
    ranges = list(zip(starts, [*starts[1:], None], strict=True))

    async def all_ids(search: AlertSearch) -> set[str]:
        found: set[str] = set()
        for start, end in ranges:
            part = await search.search_records(
                make_query(occurred_from=start, occurred_before=end)
            )
            assert not part.has_more
            found |= {item.record.ref.source_id for item in part.evidence}
        return found

    assert WITHOUT_TEAM["id"] not in own
    assert 0 < len(own) < len(everyone)
    assert await all_ids(live["limited"]) == own
    assert await all_ids(live["everything"]) == everyone
    assert await live["limited"].count_records(make_query()) == len(own)
    assert await live["everything"].count_records(make_query()) == len(everyone)


def test_an_alert_of_another_team_cannot_be_fetched_by_its_id(wazuh: WazuhIndexer) -> None:
    documents = {}
    for team in (OWN_TEAM, OTHER_TEAM, None):
        alert = next(alert for alert in STORED if _team(alert) == team)
        query = json.dumps({"query": {"term": {"id": alert["id"]}}})
        answer = wazuh.raw("admin", "GET", "/wazuh-alerts-*/_search", content=query).json()
        (hit,) = answer["hits"]["hits"]
        documents[team] = f"/{hit['_index']}/_doc/{hit['_id']}"

    def statuses(user: str) -> list[int]:
        return [wazuh.raw(user, "GET", path).status_code for path in documents.values()]

    assert statuses("everything") == [200, 200, 200]
    assert statuses("limited") == [200, 404, 404]
    assert statuses("nobody") == [403, 403, 403]


@pytest.mark.parametrize("user", ["everything", "limited", "nobody"])
def test_no_user_can_read_another_index_or_change_an_alert(wazuh: WazuhIndexer, user: str) -> None:
    with wazuh.own_index({"text": "private"}, name="other-data") as other:
        assert wazuh.raw(user, "GET", f"/{other}/_search").status_code == 403
        assert wazuh.raw(user, "GET", "/_cluster/health").status_code == 403
        body = json.dumps({"query": {"match_all": {}}})
        path = "/wazuh-alerts-*/_delete_by_query"
        assert wazuh.raw(user, "POST", path, content=body).status_code == 403


def _run_setup_script(wazuh: WazuhIndexer, *typed: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - our own script
        [SETUP_SCRIPT],
        input="".join(f"{line}\n" for line in typed),
        env={"PATH": os.environ["PATH"]} | wazuh.script_settings(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_the_setup_script_ends_the_right_to_add_false_alerts(wazuh: WazuhIndexer) -> None:
    """By default every user owns the index with their name, and can call it an alert index."""
    api = "/_plugins/_security/api"
    as_alerts = json.dumps({"aliases": {"wazuh-alerts-limited": {}}})
    made = ("internalusers/anna", "roles/alerts_team_a")
    try:
        wazuh.admin("PUT", f"{api}/rolesmapping/own_index", {"users": ["*"]})
        # The control: with that right it works.
        assert wazuh.raw("limited", "PUT", "/limited", content=as_alerts).status_code == 200
        password = secrets.token_urlsafe(16)
        typed = ("team_a", "anna", wazuh.password("admin"), "yes", password, password)
        # The false alert index is found, although its name is only a second one.
        stopped = _run_setup_script(wazuh, *typed)
        assert "alerts: limited." in stopped.stderr
        wazuh.admin("DELETE", "/limited")
        typed = (*typed[:3], password, password)
        result = _run_setup_script(wazuh, *typed)

        assert result.returncode == 0, result.stderr
        # Again, for a new password: the script must know the role that it made.
        password = secrets.token_urlsafe(16)
        again = _run_setup_script(wazuh, *typed[:3], password, password)
        assert again.returncode == 0, again.stderr
        assert "gets a new password" in again.stdout
        for method, path in (("PUT", "/limited"), ("PUT", "/limited/_doc/1")):
            assert wazuh.raw("limited", method, path, content=as_alerts).status_code == 403
    finally:
        for path in ("/limited", *(f"{api}/{name}" for name in made)):
            wazuh.raw("admin", "DELETE", path)
        wazuh.raw("admin", "DELETE", f"{api}/rolesmapping/own_index")


async def test_a_new_alert_for_each_team_reaches_only_its_team(
    wazuh: WazuhIndexer, live: dict[str, AlertSearch]
) -> None:
    alert = _changed(_with_rule("5760"), 900)
    teams = [
        alert | {"id": f"900.{number}", "agent": {"name": "new-machine"} | labels}
        for number, labels in enumerate(
            [{"labels": {"team": OWN_TEAM}}, {"labels": {"team": OTHER_TEAM}}, {}]
        )
    ]
    query = make_query(("machine", "equals", "new-machine"))
    with wazuh.own_index(*teams):
        found = {user: await search.search_records(query) for user, search in live.items()}

    ids = {
        user: sorted(item.record.ref.source_id for item in result.evidence)
        for user, result in found.items()
    }
    assert ids == {"everything": ["900.0", "900.1", "900.2"], "limited": ["900.0"]}


# Alerts by their ids


def _ref(alert: Mapping) -> SourceRef:
    return SourceRef(source="wazuh", instance="lab", source_id=alert["id"])


def _hash(alert: Mapping) -> bytes:
    return sha256(json.dumps(alert, sort_keys=True).encode()).digest()


async def _fetch_one(search: AlertSearch, alert: Mapping) -> FetchedAlert:
    (found,) = await search.fetch_alerts([_ref(alert)])
    return found


async def test_every_alert_by_its_id_for_each_user(live: dict[str, AlertSearch]) -> None:
    for start in range(0, len(STORED), MAX_FETCHED_IDS):
        part = STORED[start : start + MAX_FETCHED_IDS]
        found = {
            user: await search.fetch_alerts([_ref(alert) for alert in part])
            for user, search in live.items()
        }

        for alert, everything, limited in zip(part, *found.values(), strict=True):
            (copy,) = everything.copies
            assert copy.evidence.record == map_alert(alert)
            assert copy.source_hash == _hash(alert)
            expected = everything if _team(alert) == OWN_TEAM else FetchedAlert(ref=_ref(alert))
            assert limited == expected


async def test_an_alert_that_is_restricted_and_then_deleted(
    wazuh: WazuhIndexer, live: dict[str, AlertSearch]
) -> None:
    alert = _changed(_with_rule("5760"), 901, agent={"labels": {"team": OWN_TEAM}})
    nothing = FetchedAlert(ref=_ref(alert))
    this_alert = {"query": {"term": {"id": alert["id"]}}}
    with wazuh.own_index(alert) as index:
        before = {user: await _fetch_one(search, alert) for user, search in live.items()}

        move = {"script": {"source": f"ctx._source.agent.labels.team = '{OTHER_TEAM}'"}}
        wazuh.admin("POST", f"/{index}/_update_by_query?refresh=true", this_alert | move)
        restricted = {user: await _fetch_one(search, alert) for user, search in live.items()}

        wazuh.admin("POST", f"/{index}/_delete_by_query?refresh=true", this_alert)
        deleted = {user: await _fetch_one(search, alert) for user, search in live.items()}

    assert before["limited"] == before["everything"]
    assert before["limited"].confirms(_hash(alert))
    assert restricted["limited"] == nothing
    # Another label is a change of the alert, and who may still read it can see that.
    assert not restricted["everything"].cannot_be_read
    assert (
        restricted["everything"].copies[0].source_hash != before["limited"].copies[0].source_hash
    )
    assert deleted == {"everything": nothing, "limited": nothing}


async def test_saved_alerts_that_are_restricted_changed_and_deleted(
    wazuh: WazuhIndexer, live: dict[str, AlertSearch]
) -> None:
    kept, moved, edited, removed = alerts = [
        _changed(_with_rule("5760"), number, agent={"labels": {"team": OWN_TEAM}})
        for number in range(904, 908)
    ]
    items = [SavedItem(ref=_ref(alert), source_hash=_hash(alert)) for alert in alerts]

    def only(alert: Mapping) -> dict:
        return {"query": {"term": {"id": alert["id"]}}}

    with wazuh.own_index(*alerts) as index:
        before = {user: await search.check_saved(items) for user, search in live.items()}
        for alert, change in (
            (moved, f"ctx._source.agent.labels.team = '{OTHER_TEAM}'"),
            (edited, "ctx._source.full_log = 'edited'"),
        ):
            body = only(alert) | {"script": {"source": change}}
            wazuh.admin("POST", f"/{index}/_update_by_query?refresh=true", body)
        wazuh.admin("POST", f"/{index}/_delete_by_query?refresh=true", only(removed))
        after = {user: await search.check_saved(items) for user, search in live.items()}

    for user in live:
        assert list(before[user].values()) == [SourceState.UNCHANGED] * 4
        assert after[user] == {
            item: SourceState.UNCHANGED if item == items[0] else SourceState.NOT_CONFIRMED
            for item in items
        }
    assert kept["id"] == items[0].ref.source_id


async def test_an_id_that_both_teams_have(
    wazuh: WazuhIndexer, live: dict[str, AlertSearch]
) -> None:
    own, other = (
        _changed(_with_rule("5760"), 902, agent={"labels": {"team": team}})
        for team in (OWN_TEAM, OTHER_TEAM)
    )
    with wazuh.own_index(own, other):
        found = {user: await _fetch_one(search, own) for user, search in live.items()}

    confirmed = {
        user: (item.confirms(_hash(own)), item.confirms(_hash(other)))
        for user, item in found.items()
    }
    assert confirmed == {"everything": (True, True), "limited": (True, False)}


async def test_odd_ids_are_only_text(wazuh: WazuhIndexer, live: dict[str, AlertSearch]) -> None:
    alert = _changed(_with_rule("5760"), 903)
    # The index finds the list by each id in it, but it is no id that we can read.
    listed = alert | {"id": ["listed", "other"]}
    wanted = [alert | {"id": text} for text in ("*", alert["id"][:-1] + "?", "_all", "listed")]
    with wazuh.own_index(alert, listed):
        found = await live["everything"].fetch_alerts([_ref(item) for item in [*wanted, alert]])

    assert [item.cannot_be_read for item in found] == [True] * len(wanted) + [False]


async def test_an_id_with_too_many_alerts_is_an_error(
    wazuh: WazuhIndexer, live: dict[str, AlertSearch]
) -> None:
    alert = _changed(_with_rule("5760"), 904)
    most = 2 * MAX_FETCHED_IDS
    with wazuh.own_index(*[alert] * most) as index:
        assert len((await _fetch_one(live["everything"], alert)).copies) == most
        wazuh.load([(index, alert)])
        with pytest.raises(RetrievalError, match="fewer"):
            await _fetch_one(live["everything"], alert)


# Alerts that cannot be read


async def test_alerts_that_cannot_be_read_are_counted_and_reported(
    wazuh: WazuhIndexer, live: dict[str, AlertSearch], caplog: pytest.LogCaptureFixture
) -> None:
    machine = {"agent": {"name": "odd-machine"}}
    good = _changed(_with_rule("5760"), 1, **machine)
    no_id = {name: value for name, value in good.items() if name != "id"}
    no_address = _changed(good, 2, data={"srcip": "private-host-name"})
    level = _changed(good, 3, rule={"level": 5.0})
    with wazuh.own_index(good, good, no_id, no_address, level):
        query = make_query(("machine", "equals", "odd-machine"))
        for oldest_first in (False, True):
            change = query.model_copy(update={"oldest_first": oldest_first})
            found, count = await ask(live["everything"], change)

            # The same id twice is two stored alerts, and both are shown.
            assert [item.record.ref.source_id for item in found.evidence] == [good["id"]] * 2
            assert (found.unreadable, found.has_more, count) == (3, False, 5)
        cut = await live["everything"].search_records(query.model_copy(update={"limit": 4}))

    assert len(cut.evidence) + cut.unreadable == 4
    assert cut.has_more
    assert "Alert cannot be read" in caplog.text
    assert "private-host-name" not in caplog.text


# Failures. None of them may look like "nothing found".


async def failure(
    wazuh: WazuhIndexer,
    caplog: pytest.LogCaptureFixture,
    user: str = "everything",
    *,
    query: RecordQuery | None = None,
    **changes: object,
) -> RetrievalError:
    """The error of a search. A count and a fetch must fail the same way, and nothing may leak."""
    caplog.set_level(logging.DEBUG)
    query = query or make_query()
    indexer, _ = wazuh.connect(user, **changes)
    async with indexer:
        search = AlertSearch(indexer)
        with pytest.raises(RetrievalError) as searched:
            await search.search_records(query)
        with pytest.raises(RetrievalError) as counted:
            await search.count_records(query)
        with pytest.raises(RetrievalError) as fetched:
            await search.fetch_alerts([_ref(WITHOUT_TEAM)])
    errors = (searched.value, counted.value, fetched.value)
    assert len({(type(error), str(error)) for error in errors}) == 1
    for error in errors:
        assert error.__context__ is None
        assert error.__cause__ is None
        for secret in (wazuh.password(user), changes.get("password"), "Basic "):
            assert secret is None or secret not in f"{error!r} {caplog.text}"
    return searched.value


async def test_a_wrong_password(wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture) -> None:
    error = await failure(wazuh, caplog, password="not-the-password")  # noqa: S106

    assert str(error) == "Wazuh refused the login"
    assert not isinstance(error, TemporaryRetrievalError)


async def test_a_login_without_rights(
    wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture
) -> None:
    error = await failure(wazuh, caplog, "nobody")

    assert str(error) == "this login may not read the alerts in Wazuh"
    assert not isinstance(error, TemporaryRetrievalError)


@pytest.mark.parametrize("user", ["everything", "limited"])
async def test_a_closed_index_stops_every_search(
    wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture, user: str
) -> None:
    with wazuh.own_index(_changed(_with_rule("5760"), 1)) as index:
        wazuh.admin("POST", f"/{index}/_close")
        error = await failure(wazuh, caplog, user)

    assert str(error) == "an alert index is closed in Wazuh, so no search is complete"
    assert not isinstance(error, TemporaryRetrievalError)


async def test_a_part_of_the_alerts_that_is_not_available(
    wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture
) -> None:
    with wazuh.own_index() as index:
        # No machine fits this rule, so the index is there but its data is not.
        nowhere = {"index.routing.allocation.require._name": "no-such-node"}
        wazuh.admin("PUT", f"/{index}?wait_for_active_shards=0", {"settings": nowhere})
        error = await failure(wazuh, caplog)

    assert str(error) == "Wazuh answered with status 503"
    assert isinstance(error, TemporaryRetrievalError)


async def test_an_index_that_cannot_be_sorted(wazuh: WazuhIndexer) -> None:
    """Some shards refuse the search. The rest could answer, but that would hide alerts."""
    # Not a name of the template, which would set the right type.
    with wazuh.own_index(name="wazuh-alerts-other") as index:
        text = {"properties": {"timestamp": {"type": "text"}}}
        wazuh.admin("PUT", f"/{index}", {"mappings": text})
        wazuh.load([(index, _changed(_with_rule("5760"), 1))])
        indexer, _ = wazuh.connect()
        async with indexer:
            with pytest.raises(RetrievalError) as caught:
                await AlertSearch(indexer).search_records(make_query())

    assert str(caught.value) == "Wazuh answered with status 400"
    assert not isinstance(caught.value, TemporaryRetrievalError)


async def test_an_indexer_that_does_not_answer(
    wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture
) -> None:
    with wazuh.silent():
        error = await failure(wazuh, caplog, timeout_seconds=1)

    assert str(error) == "Wazuh gave no answer within 1 second(s)"
    assert isinstance(error, TemporaryRetrievalError)


# These two take the alerts or the indexer away, so they come last.


async def test_no_alert_index_at_all(
    wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture
) -> None:
    wazuh.remove_all_alerts()
    error = await failure(wazuh, caplog)

    assert str(error) == "Wazuh has no alert index"
    assert not isinstance(error, TemporaryRetrievalError)


async def test_a_stopped_indexer(wazuh: WazuhIndexer, caplog: pytest.LogCaptureFixture) -> None:
    with wazuh.stopped():
        error = await failure(wazuh, caplog)

    assert str(error) == "Wazuh cannot be reached: ConnectError"
    assert isinstance(error, TemporaryRetrievalError)
