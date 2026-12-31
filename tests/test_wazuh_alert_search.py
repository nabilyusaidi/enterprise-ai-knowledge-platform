"""Turns searches into requests for the Wazuh indexer, and its hits into evidence."""

import json
import logging
import re
import threading
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath

import httpx2
import pytest
from fake_retriever import FakeRetriever
from wazuh_samples import ALERT_RECORDS, ALERTS, RAW_ALERTS

from knowledge_platform.core import (
    DocumentQuery,
    FieldCheckError,
    RecordQuery,
    RetrievalError,
    Retriever,
)
from knowledge_platform.packs.wazuh import AlertSearch, Indexer, IndexerSettings, WazuhLogin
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

    assert callable(retriever.search_documents)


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


async def test_another_source_or_a_document_search_is_an_error() -> None:
    server = Server()
    search = search_on(server)
    documents = DocumentQuery.model_validate({"access_labels": ["soc"], "text": "ssh", "limit": 5})

    with pytest.raises(RetrievalError, match="alerts"):
        await search.search_records(make_query(source="assets"))
    with pytest.raises(RetrievalError, match="alerts"):
        await search.count_records(make_query(source="assets"))
    with pytest.raises(RetrievalError, match="documents"):
        await search.search_documents(documents)
    assert server.bodies == []


@pytest.mark.parametrize("name", ["unknown", "log"])
async def test_a_filter_that_does_not_fit_is_refused(name: str) -> None:
    server = Server()

    with pytest.raises(FieldCheckError, match=name):
        await search_on(server).search_records(make_query((name, "equals", "x")))
    with pytest.raises(FieldCheckError, match=name):
        await search_on(server).count_records(make_query((name, "equals", "x")))
    assert server.bodies == []
