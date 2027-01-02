"""Turns searches into requests for the Wazuh indexer, and its hits into evidence."""

import json
import logging
import re
import threading
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import PurePosixPath

import httpx2
import pytest
from fake_retriever import FakeRetriever
from wazuh_samples import ALERT_RECORDS, ALERTS, RAW_ALERTS

from knowledge_platform.core import (
    FieldCheckError,
    RecordQuery,
    RetrievalError,
    Retriever,
    SavedItem,
    SourceChecker,
    SourceRef,
    SourceState,
    TemporaryRetrievalError,
)
from knowledge_platform.packs.wazuh import AlertSearch, Indexer, IndexerSettings, WazuhLogin
from knowledge_platform.packs.wazuh.alert_search import MAX_FETCHED_IDS, AlertCopy, FetchedAlert
from knowledge_platform.packs.wazuh.mapping import SERVICE_PATH

pytestmark = pytest.mark.anyio

PRIVATE = "private-log-line"
NOON = datetime(2026, 12, 24, 12, tzinfo=UTC)
UNKNOWN_ACCOUNT_RULES = ["5710", "5712"]


class Server:
    """Remembers each request and gives the same hits every time."""

    def __init__(self, *sources: object, total: int | None = None) -> None:
        self.bodies: list[dict] = []
        self._sources = sources
        self._total = len(sources) if total is None else total

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        self.bodies.append(body)
        hits = [
            {"_index": "wazuh-alerts-1", "_id": f"doc{number}", "_source": source}
            for number, source in enumerate(self._sources[: body["size"]])
        ]
        answer = {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {"total": {"value": self._total, "relation": "eq"}, "hits": hits},
        }

        async def content() -> AsyncIterator[bytes]:
            yield json.dumps(answer).encode()

        return httpx2.Response(200, content=content())


def search_on(server: Callable[[httpx2.Request], httpx2.Response]) -> AlertSearch:
    settings = IndexerSettings(
        url="https://indexer:9200", instance="lab", certificate_authority="ca.pem"
    )
    login = WazuhLogin(name="analyst", password="invented")  # noqa: S106
    return AlertSearch(Indexer(settings, login, transport=httpx2.MockTransport(server)))


def make_query(*filters: tuple[str, str, object], **changes: object) -> RecordQuery:
    values = {"access_labels": ["soc"], "source": "wazuh", "limit": 100}
    items = [{"field": name, "operator": how, "value": value} for name, how, value in filters]
    return RecordQuery.model_validate(values | {"filters": items} | changes)


async def sent(*filters: tuple[str, str, object], **changes: object) -> dict:
    server = Server()
    await search_on(server).search_records(make_query(*filters, **changes))
    (body,) = server.bodies
    return body


def matches(condition: Mapping, alert: Mapping) -> bool:
    """What the indexer does with the few kinds of condition that we send."""
    ((kind, inner),) = condition.items()
    if kind == "match_none":
        return False
    if kind == "bool":
        should = inner.get("should")
        return (
            all(matches(item, alert) for item in inner.get("filter", []))
            and not any(matches(item, alert) for item in inner.get("must_not", []))
            and (should is None or any(matches(item, alert) for item in should))
        )
    ((path, wanted),) = inner.items()
    found = alert
    for name in path.split("."):
        found = found.get(name) if isinstance(found, Mapping) else None
    values = [] if found is None else found if isinstance(found, list) else [found]
    if kind == "terms":
        return any(value in wanted for value in values)
    if kind == "regexp":
        return any(re.fullmatch(wanted["value"], value, re.DOTALL) for value in values)
    assert kind == "range"
    if path == "timestamp":
        assert wanted["format"] == "strict_date_optional_time"
        # The indexer keeps whole milliseconds.
        moment = datetime.fromisoformat(values[0])
        moment -= timedelta(microseconds=moment.microsecond % 1000)
        limits = {
            how: datetime.fromisoformat(value) for how, value in wanted.items() if how != "format"
        }
        values = [moment]
    else:
        limits = wanted
    compare = {
        "gte": lambda value, limit: value >= limit,
        "lte": lambda value, limit: value <= limit,
        "lt": lambda value, limit: value < limit,
    }
    return bool(values) and all(compare[how](values[0], limit) for how, limit in limits.items())


async def matching_ids(*filters: tuple[str, str, object], **changes: object) -> set[str]:
    body = await sent(*filters, **changes)
    return {alert["id"] for alert in RAW_ALERTS if matches(body["query"], alert)}


def test_follows_the_retriever_contract() -> None:
    retriever: Retriever = search_on(Server())

    assert callable(retriever.search_records)
    assert callable(retriever.count_records)


async def test_every_value_of_every_field_finds_what_the_mapped_samples_hold() -> None:
    memory = FakeRetriever(ALERTS.field_list, ALERT_RECORDS)
    checked = set()
    for spec in ALERTS.field_list.filterable:
        values = {
            record.fields[spec.name] for record in ALERT_RECORDS if spec.name in record.fields
        }
        operators = {"integer": ["equals", "at_least", "at_most"], "text_list": ["contains"]}
        if spec.type == "text_list":
            values = {item for value in values for item in value}
        for operator in operators.get(spec.type, ["equals"]):
            for value in values:
                wanted = (spec.name, operator, value)
                expected = await memory.search_records(make_query(*[wanted]))
                count = await memory.count_records(make_query(*[wanted]))
                found = await matching_ids(wanted)
                assert len(found) == count, wanted
                assert {item.record.ref.source_id for item in expected.evidence} <= found
                checked.add(spec.name)
    assert checked == {spec.name for spec in ALERTS.field_list.filterable}


def test_the_stand_in_leaves_out_an_alert_without_the_field() -> None:
    for condition in (
        {"range": {"rule.level": {"gte": 0}}},
        {"terms": {"rule.level": [0]}},
        {"regexp": {"rule.level": {"value": ".*"}}},
    ):
        assert not matches(condition, {})


async def test_any_of_joins_the_values() -> None:
    names = ["login_failed", "service_added", "file_added", "no such activity"]
    expected = {
        record.ref.source_id for record in ALERT_RECORDS if record.fields.get("activity") in names
    }

    assert expected
    assert await matching_ids(("activity", "any_of", names)) == expected


@pytest.mark.parametrize("wanted", ["no such activity", "", "5710", "Login_failed"])
async def test_an_unknown_activity_matches_nothing(wanted: str) -> None:
    assert (await sent(("activity", "equals", wanted)))["query"] == {
        "bool": {"filter": [{"match_none": {}}]}
    }


@pytest.mark.parametrize(
    "path",
    [
        "/etc/systemd/system/x.service",
        "/etc/systemd",
        "systemd",
        "systemd/x",
        "/etc//systemd//x",
        "/etc/systemd-old/x",
        "/etc/my-systemd/x",
        "/etc/systemd.conf",
        "/etc/Systemd/x",
        "/a\nb/systemd/x",
    ],
)
def test_the_path_rule_looks_at_whole_folder_names(path: str) -> None:
    found = re.fullmatch(SERVICE_PATH, path, re.DOTALL) is not None

    assert found is ("systemd" in PurePosixPath(path).parts)


async def test_the_account_depends_on_the_rule() -> None:
    unknown = {"terms": {"rule.id": UNKNOWN_ACCOUNT_RULES}}

    account = await sent(("account", "equals", "root"))
    acting = await sent(("acting_account", "equals", "root"))

    assert account["query"]["bool"]["filter"] == [
        {
            "bool": {
                "should": [
                    {"bool": {"filter": [unknown, {"terms": {"data.srcuser": ["root"]}}]}},
                    {
                        "bool": {
                            "filter": [{"terms": {"data.dstuser": ["root"]}}],
                            "must_not": [unknown],
                        }
                    },
                ],
                "minimum_should_match": 1,
            }
        }
    ]
    assert acting["query"]["bool"]["filter"] == [
        {"bool": {"filter": [{"terms": {"data.srcuser": ["root"]}}], "must_not": [unknown]}}
    ]


async def test_an_ipv6_address_is_searched_in_each_spelling() -> None:
    body = await sent(("source_ip", "any_of", ["2001:db8::1", "10.0.0.1"]))

    ((condition,),) = [body["query"]["bool"]["filter"]]
    assert set(condition["terms"]["data.srcip"]) == {
        "10.0.0.1",
        "2001:db8::1",
        "2001:DB8::1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
        "2001:0DB8:0000:0000:0000:0000:0000:0001",
    }


@pytest.mark.parametrize(
    "text", ['"', "\\", "*", "?", "/", "[a-z]", "{}", "a OR b", "' ; --", "é"]
)
async def test_special_characters_are_only_text(text: str) -> None:
    body = await sent(("machine", "equals", text), ("rule_groups", "contains", text))

    assert body["query"]["bool"]["filter"] == [
        {"terms": {"agent.name": [text]}},
        {"terms": {"rule.groups": [text]}},
    ]


async def test_the_largest_search_is_sent_whole() -> None:
    addresses = [f"2001:db8::{number:x}" for number in range(1, 101)]
    body = await sent(*[("source_ip", "any_of", addresses)] * 20)

    assert len(body["query"]["bool"]["filter"]) == 20
    assert len(body["query"]["bool"]["filter"][0]["terms"]["data.srcip"]) <= 400


@pytest.mark.parametrize(("oldest_first", "order"), [(False, "desc"), (True, "asc")])
async def test_the_order_is_time_then_the_id_as_a_number(oldest_first: bool, order: str) -> None:
    body = await sent(oldest_first=oldest_first, limit=5)

    time, length, alert_id = body["sort"]
    assert time == {"timestamp": {"order": order}}
    assert length["_script"]["order"] == order
    assert "doc['id'].size() == 0" in length["_script"]["script"]["source"]
    assert alert_id == {"id": {"order": order}}
    assert body["size"] == 6


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        (0, "2026-12-24T12:00:00.000+00:00"),
        (1, "2026-12-24T12:00:00.001+00:00"),
        (1000, "2026-12-24T12:00:00.001+00:00"),
        (1001, "2026-12-24T12:00:00.002+00:00"),
    ],
)
async def test_time_limits_are_rounded_up_to_milliseconds(extra: int, expected: str) -> None:
    start = NOON + timedelta(microseconds=extra)

    body = await sent(occurred_from=start, occurred_before=start + timedelta(hours=1))

    ((condition,),) = [body["query"]["bool"]["filter"]]
    assert condition["range"]["timestamp"] == {
        "gte": expected,
        "lt": expected.replace("T12", "T13"),
        "format": "strict_date_optional_time",
    }


async def test_the_last_moment_there_is() -> None:
    last = datetime.max.replace(tzinfo=UTC)

    body = await sent(occurred_before=last)

    limit = body["query"]["bool"]["filter"][0]["range"]["timestamp"]["lt"]
    assert limit == "9999-12-31T23:59:59.999+00:00"


async def test_hits_become_the_same_records_as_from_the_files() -> None:
    alerts = RAW_ALERTS[:5]

    found = await search_on(Server(*alerts)).search_records(make_query())

    records = {record.ref.source_id: record for record in ALERT_RECORDS}
    assert [item.record for item in found.evidence] == [records[item["id"]] for item in alerts]
    assert (found.has_more, found.unreadable) == (False, 0)


async def test_each_result_of_a_search_carries_the_hash_of_its_source() -> None:
    found = await search_on(Server(*RAW_ALERTS)).search_records(make_query())

    assert found.evidence
    hashes = [item.source_hash for item in found.evidence]
    assert hashes == [hash_of(alert) for alert in RAW_ALERTS[: len(hashes)]]


async def test_a_cut_list_says_so() -> None:
    server = Server(*RAW_ALERTS[:3])

    found = await search_on(server).search_records(make_query(limit=2))

    assert (len(found.evidence), found.has_more) == (2, True)


async def test_the_count_is_a_search_without_hits() -> None:
    server = Server(total=1234)

    assert (
        await search_on(server).count_records(make_query(("machine", "equals", "web-01"))) == 1234
    )
    (body,) = server.bodies
    assert body["size"] == 0
    assert "sort" not in body


async def test_alerts_are_mapped_in_another_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    threads = []
    convert = AlertSearch._to_evidences

    def watched(search: AlertSearch, hits: object) -> object:
        threads.append(threading.current_thread())
        return convert(search, hits)

    monkeypatch.setattr(AlertSearch, "_to_evidences", watched)

    await search_on(Server(RAW_ALERTS[0])).search_records(make_query())

    assert threads
    assert threads[0] is not threading.main_thread()


async def test_alerts_that_cannot_be_read_are_counted(caplog: pytest.LogCaptureFixture) -> None:
    good = RAW_ALERTS[0]
    deep: dict = {}
    for _ in range(100):
        deep = {"a": deep}
    bad = [
        {name: value for name, value in good.items() if name != "id"},
        good | {"id": 5},
        good | {"id": ""},
        good | {"id": "x" * 513},
        good | {"timestamp": PRIVATE},
        good | {"rule": good["rule"] | {"level": PRIVATE}},
        good | {"data": {"srcip": PRIVATE}},
        good | {"agent": None},
        good | {"data": deep},
        {},
    ]

    found = await search_on(Server(*bad, good)).search_records(make_query())

    assert [item.record.ref.source_id for item in found.evidence] == [good["id"]]
    assert found.unreadable == len(bad)
    lines = [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING]
    assert len(lines) == len(bad)
    assert "wazuh-alerts-1" in lines[0]
    assert "doc0" in lines[0]
    assert PRIVATE not in caplog.text


async def test_the_same_id_twice_is_shown_twice() -> None:
    found = await search_on(Server(RAW_ALERTS[0], RAW_ALERTS[0])).search_records(make_query())

    assert (len(found.evidence), found.unreadable) == (2, 0)


@pytest.mark.parametrize("changes", [{"access_labels": ["hr"]}, {"kinds": ["ticket"]}])
async def test_other_labels_and_kinds_find_nothing_without_a_request(
    changes: dict[str, object],
) -> None:
    server = Server(RAW_ALERTS[0])
    search = search_on(server)

    found = await search.search_records(make_query(**changes))

    assert (found.evidence, found.has_more, found.unreadable) == ((), False, 0)
    assert await search.count_records(make_query(**changes)) == 0
    assert server.bodies == []


async def test_another_source_is_an_error() -> None:
    server = Server()
    search = search_on(server)

    with pytest.raises(RetrievalError, match="alerts"):
        await search.search_records(make_query(source="assets"))
    with pytest.raises(RetrievalError, match="alerts"):
        await search.count_records(make_query(source="assets"))
    assert server.bodies == []


@pytest.mark.parametrize("name", ["unknown", "log"])
async def test_a_filter_that_does_not_fit_is_refused(name: str) -> None:
    server = Server()

    with pytest.raises(FieldCheckError, match=name):
        await search_on(server).search_records(make_query((name, "equals", "x")))
    with pytest.raises(FieldCheckError, match=name):
        await search_on(server).count_records(make_query((name, "equals", "x")))
    assert server.bodies == []


# Alerts by their ids


def make_ref(source_id: str, **changes: str) -> SourceRef:
    values = {"source": "wazuh", "instance": "lab", "source_id": source_id}
    return SourceRef.model_validate(values | changes)


def hash_of(alert: Mapping[str, object]) -> bytes:
    """Written out here as docs/interfaces.md describes it."""
    return sha256(json.dumps(alert, sort_keys=True).encode()).digest()


async def test_alerts_by_id_come_with_their_content_and_hash_in_one_request() -> None:
    first, second = RAW_ALERTS[:2]
    server = Server(first, second)
    refs = [make_ref(second["id"]), make_ref("gone"), make_ref(first["id"])]

    found = await search_on(server).fetch_alerts([*refs, refs[0]])

    records = {record.ref.source_id: record for record in ALERT_RECORDS}
    assert [item.ref for item in found] == refs
    assert [item.cannot_be_read for item in found] == [False, True, False]
    for item, alert in ((found[0], second), (found[2], first)):
        (copy,) = item.copies
        assert copy.evidence.record == records[alert["id"]]
        assert copy.source_hash == hash_of(alert)
    assert found[1] == FetchedAlert(ref=refs[1])
    (body,) = server.bodies
    assert body["size"] == 2 * MAX_FETCHED_IDS
    assert body["query"] == {
        "bool": {"filter": [{"terms": {"id": [second["id"], "gone", first["id"]]}}]}
    }


async def test_the_hash_depends_on_the_whole_source_and_not_on_its_order() -> None:
    alert = RAW_ALERTS[0]
    turned = dict(reversed(alert.items()))
    # A part that the mapping does not use.
    changed = alert | {"not_mapped": 1}
    # The mapping removes this character, so only the hash shows the difference.
    odd = alert | {"full_log": alert["full_log"] + "\ud800"}
    ref = make_ref(alert["id"])

    found = [
        (await search_on(Server(source)).fetch_alerts([ref]))[0].copies[0]
        for source in (alert, turned, changed, odd)
    ]

    assert len({copy.evidence.record.model_dump_json() for copy in found}) == 1
    assert found[0].source_hash == found[1].source_hash
    assert len({copy.source_hash for copy in found}) == 3


async def test_the_hash_of_a_fixed_alert_never_changes() -> None:
    """Saved evidence keeps this hash, so another form would make all of it look changed."""
    alert = {
        "timestamp": "2026-12-24T12:00:00.000+0000",
        "rule": {"level": 5, "id": "5760", "description": "Example", "groups": ["sshd", "login"]},
        "agent": {"name": "web-01"},
        "id": "1790000000.1",
        "full_log": 'Grüße "admin"',
        "data": {"share": 0.5, "large": 10**24},
    }

    (found,) = await search_on(Server(alert)).fetch_alerts([make_ref(alert["id"])])

    # Made with sha256sum from the JSON text, so not with the code that is tested.
    expected = bytes.fromhex("5f190a3f7c074c7d60790ec62a75f39d4ea0358a734af29f0f9e1982f2239403")
    assert found.copies[0].source_hash == expected
    assert found.confirms(expected)


@pytest.mark.parametrize("copies", [0, 1])
@pytest.mark.parametrize(
    ("change", "error"),
    [
        (bytes.hex, TypeError),
        (bytearray, TypeError),
        (lambda _: None, TypeError),
        (lambda value: value[:-1], ValueError),
        (lambda value: value + b"0", ValueError),
        (lambda value: value.hex().encode(), ValueError),
        (lambda _: b"", ValueError),
    ],
)
async def test_a_value_that_is_no_hash_is_an_error_and_not_a_difference(
    copies: int, change: Callable[[bytes], object], error: type[Exception]
) -> None:
    alert = RAW_ALERTS[0]
    (found,) = await search_on(Server(*[alert] * copies)).fetch_alerts([make_ref(alert["id"])])

    with pytest.raises(error, match="32 bytes"):
        found.confirms(change(hash_of(alert)))
    assert found.confirms(hash_of(alert)) is bool(copies)
    assert found.confirms(bytes(32)) is False


async def test_an_id_with_two_alerts_gives_both() -> None:
    alert = RAW_ALERTS[0]
    other = alert | {"full_log": "another line"}

    (found,) = await search_on(Server(alert, other)).fetch_alerts([make_ref(alert["id"])])

    assert [copy.source_hash for copy in found.copies] == [hash_of(alert), hash_of(other)]


async def test_another_alert_with_the_same_id_does_not_confirm_a_hidden_one() -> None:
    hidden = RAW_ALERTS[0]
    visible = hidden | {"full_log": PRIVATE}

    (found,) = await search_on(Server(visible)).fetch_alerts([make_ref(hidden["id"])])

    assert not found.cannot_be_read
    assert found.confirms(hash_of(visible))
    assert not found.confirms(hash_of(hidden))
    assert PRIVATE not in repr(found)


async def test_an_alert_that_cannot_be_mapped_cannot_be_read(
    caplog: pytest.LogCaptureFixture,
) -> None:
    good, bad = RAW_ALERTS[0], RAW_ALERTS[1] | {"timestamp": PRIVATE}
    half = good | {"timestamp": PRIVATE}
    refs = [make_ref(good["id"]), make_ref(bad["id"])]

    found = await search_on(Server(good, half, bad)).fetch_alerts(refs)

    assert [(len(item.copies), item.unreadable) for item in found] == [(1, 1), (0, 1)]
    assert [item.cannot_be_read for item in found] == [False, True]
    assert PRIVATE not in caplog.text


@pytest.mark.parametrize("odd_id", [["wanted", "other"], {"a": 1}, 5, None, "other"])
async def test_an_answer_with_another_id_confirms_nothing(odd_id: object) -> None:
    """The indexer also finds an alert whose id is a list with the id in it."""
    server = Server(RAW_ALERTS[0] | {"id": odd_id})

    (found,) = await search_on(server).fetch_alerts([make_ref("wanted")])

    assert found.cannot_be_read


async def test_an_alert_of_another_wazuh_is_not_confirmed_by_this_one() -> None:
    alert = RAW_ALERTS[0]
    server = Server(alert)
    elsewhere, here = make_ref(alert["id"], instance="other"), make_ref(alert["id"])

    found = await search_on(server).fetch_alerts([elsewhere, here])

    assert [item.cannot_be_read for item in found] == [True, False]
    assert (await search_on(server).fetch_alerts([elsewhere]))[0].cannot_be_read
    # Nothing to ask here, so the second call sent no request.
    assert len(server.bodies) == 1


async def test_only_alerts_can_be_fetched() -> None:
    server = Server()

    with pytest.raises(RetrievalError, match="alerts"):
        await search_on(server).fetch_alerts([make_ref("1"), make_ref("2", source="assets")])
    assert server.bodies == []


async def test_the_number_of_ids_has_a_limit() -> None:
    server = Server()
    refs = [make_ref(str(number)) for number in range(MAX_FETCHED_IDS + 1)]

    with pytest.raises(RetrievalError, match=f"at most {MAX_FETCHED_IDS}"):
        await search_on(server).fetch_alerts(refs)
    assert server.bodies == []
    # The same id twice counts once.
    assert len(await search_on(server).fetch_alerts([*refs[:-1], refs[0]])) == MAX_FETCHED_IDS
    assert await search_on(server).fetch_alerts([]) == ()
    assert len(server.bodies) == 1


@pytest.mark.parametrize("total", [0, 3, 5000])
async def test_an_answer_that_leaves_out_alerts_is_an_error(total: int) -> None:
    """The one left out could be the alert that fits the saved hash."""
    server = Server(*RAW_ALERTS[:2], total=total)

    with pytest.raises(RetrievalError, match="fewer"):
        await search_on(server).fetch_alerts([make_ref(RAW_ALERTS[0]["id"])])


@pytest.mark.parametrize(("status", "temporary"), [(401, False), (403, False), (503, True)])
async def test_a_wazuh_that_refuses_is_an_error_and_not_an_answer(
    status: int, temporary: bool
) -> None:
    search = search_on(lambda _: httpx2.Response(status, stream=httpx2.ByteStream(b"{}")))

    with pytest.raises(RetrievalError) as caught:
        await search.fetch_alerts([make_ref("1")])
    assert isinstance(caught.value, TemporaryRetrievalError) is temporary


async def test_a_list_that_changes_meanwhile_does_not_change_the_answer() -> None:
    alert = RAW_ALERTS[0]
    refs = [make_ref(alert["id"])]
    server = Server(alert)

    def change(request: httpx2.Request) -> httpx2.Response:
        refs[0] = make_ref("another")
        return server(request)

    (found,) = await search_on(change).fetch_alerts(refs)

    assert (found.ref.source_id, found.cannot_be_read) == (alert["id"], False)


async def test_fetched_alerts_are_mapped_in_another_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    threads = []
    convert = AlertSearch._to_copy

    def watched(search: AlertSearch, hit: object) -> AlertCopy | None:
        threads.append(threading.current_thread())
        return convert(search, hit)

    monkeypatch.setattr(AlertSearch, "_to_copy", watched)

    await search_on(Server(RAW_ALERTS[0])).fetch_alerts([make_ref(RAW_ALERTS[0]["id"])])

    assert threads
    assert threads[0] is not threading.main_thread()


# Whether saved alerts may still be read


def saved_item(alert: Mapping[str, object], **changes: str) -> SavedItem:
    return SavedItem(ref=make_ref(alert["id"], **changes), source_hash=hash_of(alert))


def test_follows_the_contract_for_checking_saved_items() -> None:
    checker: SourceChecker = search_on(Server())

    assert checker.source == ALERTS.source


async def test_saved_alerts_are_checked_in_one_request() -> None:
    same, gone, changed, elsewhere = RAW_ALERTS[:4]
    server = Server(same, changed | {"full_log": PRIVATE}, elsewhere)
    items = [
        saved_item(same),
        saved_item(gone),
        saved_item(changed),
        saved_item(elsewhere, instance="other"),
    ]

    answer = await search_on(server).check_saved(items)

    assert answer == {
        items[0]: SourceState.UNCHANGED,
        items[1]: SourceState.NOT_CONFIRMED,
        # It can be another alert with the same id, so it is not called changed.
        items[2]: SourceState.NOT_CONFIRMED,
        items[3]: SourceState.NOT_CONFIRMED,
    }
    assert len(server.bodies) == 1


async def test_two_saved_forms_of_one_alert_are_checked_each() -> None:
    now = RAW_ALERTS[0]
    older = now | {"full_log": "before"}
    server = Server(now)

    answer = await search_on(server).check_saved([saved_item(older), saved_item(now)])

    assert list(answer.values()) == [SourceState.NOT_CONFIRMED, SourceState.UNCHANGED]
    assert len(server.bodies) == 1
    assert server.bodies[0]["query"] == {"bool": {"filter": [{"terms": {"id": [now["id"]]}}]}}


async def test_a_refused_question_about_saved_alerts_is_an_error() -> None:
    search = search_on(lambda _: httpx2.Response(401, stream=httpx2.ByteStream(b"{}")))

    with pytest.raises(RetrievalError):
        await search.check_saved([saved_item(RAW_ALERTS[0])])
