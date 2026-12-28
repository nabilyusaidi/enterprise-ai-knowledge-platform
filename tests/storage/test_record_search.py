"""One set of tests for the in-memory retriever and PostgreSQL, so both follow the same rules."""

import asyncio
import logging
import random
import traceback
from collections.abc import Awaitable, Callable, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fake_retriever import FakeRetriever
from sqlalchemy import Connection, event, text
from sqlalchemy.ext.asyncio import AsyncEngine
from wazuh_mapping import ALERTS
from wazuh_samples import RAW_ALERTS, map_alert

from knowledge_platform.core import (
    FieldCheckError,
    FieldList,
    FieldSpec,
    FieldType,
    Record,
    RecordQuery,
    RetrievalError,
    SourceRef,
)
from knowledge_platform.storage import (
    DatabaseSettings,
    count_records,
    create_database_engine,
    record_search,
    search_records,
    store_records,
)

pytestmark = pytest.mark.anyio

NOON = datetime(2026, 12, 24, 12, tzinfo=UTC)
HOUR = timedelta(hours=1)
SPECS = {
    "word": FieldType.TEXT,
    "whole": FieldType.INTEGER,
    "decimal": FieldType.NUMBER,
    "flag": FieldType.BOOLEAN,
    "moment": FieldType.DATETIME,
    "ip": FieldType.IP,
    "words": FieldType.TEXT_LIST,
}
FIELDS = FieldList(
    specs=(
        *(
            FieldSpec(name=name, type=field_type, description=name, filterable=True)
            for name, field_type in SPECS.items()
        ),
        FieldSpec(name="log", type=FieldType.TEXT, description="Original line"),
    )
)
HOSTILE = [
    "'; DROP TABLE records; --",
    "\"}' OR 1=1 --",
    "100%",
    "a_c",
    "back\\slash",
    "%s %(name)s :name $1",
    '{"a": 1}',
    "line\nbreak",
    "é ü 漢字 🙂",
]

# Returns the ids that were found, whether there are more, and the count.
type Answer = tuple[list[str], bool, int]
type Ask = Callable[..., Awaitable[Answer]]


def make_record(source_id: str = "1", **changes: Any) -> Record:  # noqa: ANN401
    ref = SourceRef(source=changes.pop("source", "wazuh"), instance="lab", source_id=source_id)
    values = {
        "ref": ref,
        "kind": "alert",
        "title": f"Record {source_id}",
        "occurred_at": NOON,
        "access_label": "soc",
        "fields": {},
    }
    return Record(**(values | changes))


def make_query(*filters: tuple[str, str, object], **changes: object) -> RecordQuery:
    values = {"access_labels": ["soc"], "source": "wazuh", "limit": 100}
    items = [{"field": name, "operator": how, "value": value} for name, how, value in filters]
    return RecordQuery.model_validate(values | {"filters": items} | changes)


async def store(engine: AsyncEngine, records: Iterable[Record]) -> None:
    async with engine.begin() as connection:
        # One by one, because the order of storing decides between records with the same time.
        for record in records:
            await store_records(connection, [record])


@pytest.fixture(params=["memory", "postgresql"])
def ask(request: pytest.FixtureRequest) -> Ask:
    """Ask one of the two retrievers about these records."""
    if request.param == "postgresql":
        engine = request.getfixturevalue("app_engine")

        async def in_database(
            records: Iterable[Record], query: RecordQuery, fields: FieldList = FIELDS
        ) -> Answer:
            await store(engine, records)
            found = await search_records(engine, query, fields)
            ids = [item.record.ref.source_id for item in found.evidence]
            return ids, found.has_more, await count_records(engine, query, fields)

        return in_database

    async def in_memory(
        records: Iterable[Record], query: RecordQuery, fields: FieldList = FIELDS
    ) -> Answer:
        retriever = FakeRetriever(fields, records)
        found = await retriever.search_records(query)
        ids = [item.record.ref.source_id for item in found.evidence]
        return ids, found.has_more, await retriever.count_records(query)

    return in_memory


@pytest.mark.parametrize(
    ("name", "operator", "wanted", "matching", "others"),
    [
        ("word", "equals", "root", ["root"], ["Root", "root ", "roo", "", ("root",), 1]),
        ("word", "equals", "", [""], [" ", "x"]),
        ("word", "any_of", ["a", "b", "a"], ["a", "b"], ["c", "ab", ("a",)]),
        ("whole", "equals", 5, [5, 5.0], [6, "5", 55, (), -5]),
        ("whole", "equals", 1, [1], [True, "1"]),
        ("whole", "equals", 2**63 - 1, [2**63 - 1], [2**63 - 2, float(2**63)]),
        ("whole", "at_least", 9, [9, 10, 100], [8, -100, 9.5, "9", True, ("9",)]),
        ("whole", "at_most", 9, [9, 0, -100], [10, 100, 8.5, "1", False, ()]),
        ("decimal", "equals", 0.1, [0.1], [0.10000000000000002, "0.1", 0]),
        ("decimal", "equals", 5, [5, 5.0], [5.000001]),
        ("decimal", "equals", 0, [0, 0.0, -0.0], [False, 5e-324]),
        ("decimal", "at_least", 1.5, [1.5, 2, 1e300], [1, 1.4999, -1e300, True]),
        ("decimal", "at_most", 1e16, [1e16, 10**16, -5], [10**16 + 1, 1e17]),
        ("flag", "equals", True, [True], [False, 1, "true"]),
        ("flag", "equals", False, [False], [True, 0, ""]),
        (
            "moment",
            "equals",
            "2026-12-24T11:00:00+08:00",
            ["2026-12-24T03:00:00Z", "2026-12-24T03:00:00.000+00:00", "2026-12-23T19:00:00-08:00"],
            ["2026-12-24T11:00:00Z", "2026-12-24T03:00:00.000001Z", 5],
        ),
        (
            "moment",
            "at_least",
            "2026-12-24T03:00:00Z",
            ["2026-12-24T03:00:00Z", "2026-12-24T11:00:00+08:00", "9999-12-31T23:59:59Z"],
            [
                "2026-12-24T10:59:59+08:00",
                "tomorrow",
                "2027-02-30T00:00:00Z",
                "2027-01-01",
                "9999-12-31T23:59:59-08:00",
            ],
        ),
        (
            "moment",
            "at_most",
            "2026-12-24T03:00:00Z",
            ["2026-12-24T03:00:00Z", "0001-01-01T00:00:00Z", "2026-12-24T12:00:00+15:59"],
            [
                "2026-12-24T03:00:00.000001Z",
                "yesterday",
                "",
                "2026-01-01T00:00:60Z",
                "0001-01-01T00:00:00+08:00",
            ],
        ),
        ("ip", "equals", "10.0.0.1", ["10.0.0.1"], ["10.0.0.10", "110.0.0.1"]),
        ("ip", "any_of", ["10.0.0.1", "2001:db8::1"], ["2001:db8::1", "10.0.0.1"], ["10.0.0.2"]),
        ("words", "contains", "ssh", [("ssh",), ("a", "ssh")], [("sshd",), ("SSH",), (), "ssh"]),
    ],
)
async def test_each_operator_with_each_field_type(
    ask: Ask, name: str, operator: str, wanted: object, matching: list, others: list
) -> None:
    records = [
        make_record(f"{group} {number}", fields={name: value})
        for group, values in (("yes", matching), ("no", others))
        for number, value in enumerate(values)
    ]
    records.append(make_record("no field", fields={"log": "root"}))

    found, _, count = await ask(records, make_query((name, operator, wanted)))

    assert sorted(found) == [f"yes {number}" for number in range(len(matching))]
    assert count == len(matching)


@pytest.mark.parametrize("hostile", HOSTILE)
async def test_special_characters_are_only_text(ask: Ask, hostile: str) -> None:
    records = [
        make_record("same", kind=hostile, fields={"word": hostile, "words": (hostile,)}),
        make_record("other", kind="abc", fields={"word": "abc", "words": ("abc", "100")}),
    ]
    query = make_query(
        ("word", "equals", hostile),
        ("word", "any_of", [hostile]),
        ("words", "contains", hostile),
        kinds=[hostile],
    )

    assert await ask(records, query) == (["same"], False, 1)


async def test_a_record_must_match_every_filter(ask: Ask) -> None:
    records = [
        make_record("both", fields={"word": "a", "whole": 5}),
        make_record("one", fields={"word": "a", "whole": 4}),
        make_record("none", fields={"word": "b"}),
    ]

    query = make_query(("word", "equals", "a"), ("whole", "at_least", 5))

    assert await ask(records, query) == (["both"], False, 1)


async def test_other_labels_sources_and_kinds_are_left_out(ask: Ask) -> None:
    records = [
        make_record("soc"),
        make_record("network", access_label="network"),
        make_record("hr", access_label="hr"),
        make_record("asset", kind="asset"),
        make_record("ticket", source="tickets"),
    ]

    labels = make_query(access_labels=["soc", "network"], kinds=["alert", "x"])

    assert await ask(records, labels) == (["network", "soc"], False, 2)
    assert (await ask(records, make_query(access_labels=["nobody"])))[2] == 0


# The records with the same time were stored in the order of their names.
TIMES = {
    "a": NOON,
    "b": None,
    "c": NOON + HOUR,
    "d": NOON,
    "e": None,
    "f": NOON - HOUR,
    "g": NOON,
}


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, "cgdafeb"),
        ({"oldest_first": True}, "fadgcbe"),
        ({"occurred_from": NOON}, "cgda"),
        ({"occurred_from": NOON, "oldest_first": True}, "adgc"),
        ({"occurred_before": NOON}, "f"),
        ({"occurred_before": NOON + HOUR, "oldest_first": True}, "fadg"),
        ({"occurred_from": NOON, "occurred_before": NOON + HOUR}, "gda"),
    ],
)
async def test_order_and_time_range(ask: Ask, changes: dict[str, object], expected: str) -> None:
    records = [make_record(name, occurred_at=time) for name, time in TIMES.items()]

    assert await ask(records, make_query(**changes)) == (list(expected), False, len(expected))


@pytest.mark.parametrize("oldest_first", [False, True])
async def test_a_cut_list_says_so_and_the_count_ignores_the_limit(
    ask: Ask, oldest_first: bool
) -> None:
    records = [make_record(name, occurred_at=time) for name, time in TIMES.items()]
    everything = "fadgcbe" if oldest_first else "cgdafeb"

    for limit in range(1, 9):
        answer = await ask(records, make_query(limit=limit, oldest_first=oldest_first))

        assert answer == (list(everything[:limit]), limit < len(everything), len(everything))


async def test_nothing_found_is_an_empty_answer(ask: Ask) -> None:
    assert await ask([], make_query()) == ([], False, 0)


async def test_all_critical_alerts_for_an_address(ask: Ask) -> None:
    address, critical = "203.0.113.66", 10
    expected = {
        alert["id"]
        for alert in RAW_ALERTS
        if alert["rule"]["level"] >= critical and alert.get("data", {}).get("srcip") == address
    }
    query = make_query(
        ("source_ip", "equals", address), ("rule_level", "at_least", critical), limit=100
    )

    found, has_more, count = await ask(map(map_alert, RAW_ALERTS), query, ALERTS.field_list)

    assert len(expected) == 6
    assert (set(found), has_more, count) == (expected, False, 6)


@pytest.mark.parametrize("name", ["unknown", "log"])
async def test_a_filter_that_does_not_fit_is_refused(ask: Ask, name: str) -> None:
    with pytest.raises(FieldCheckError, match=name):
        await ask([], make_query((name, "equals", "x")))


VALUES: dict[str, list] = {
    "word": ["", "a", "A", "a%", "a_", "\\", '"', "é"],
    "whole": [0, 1, 5, -5, 10, 2**53 + 1, 2**63 - 1, -(2**63)],
    "decimal": [0, 1, 1.0, 0.1, 0.3, 0.30000000000000004, -2.5, 1e16, 10**16, 2.0**62, 2**62],
    "flag": [True, False],
    "moment": [
        "2026-12-24T03:00:00Z",
        "2026-12-24T11:00:00+08:00",
        "2026-12-24T03:00:00.5Z",
        "2026-12-23T22:00:00-05:30",
        "2026-12-25T00:00:00.000001Z",
        "2026-12-24T24:00:00Z",
    ],
    "ip": ["10.0.0.1", "10.0.0.2", "::1", "2001:db8::1"],
    "words": [(), ("a",), ("a", "b"), ("b", "A"), ("a", "a")],
}


def random_record(pick: random.Random, number: int) -> Record:
    names = pick.sample(sorted(VALUES), k=pick.randint(3, len(VALUES)))
    return make_record(
        str(number),
        source=pick.choice(["wazuh", "wazuh", "wazuh", "tickets"]),
        kind=pick.choice(["alert", "asset"]),
        access_label=pick.choice(["soc", "soc", "hr"]),
        occurred_at=pick.choice([None, *(NOON + HOUR * step for step in range(6))]),
        fields={name: pick.choice(VALUES[name]) for name in names},
    )


def random_filter(pick: random.Random) -> tuple[str, str, object]:
    name = pick.choice(sorted(VALUES))
    if name == "words":
        return name, "contains", pick.choice(["a", "b", "A", "c"])
    if name in {"word", "ip"} and pick.random() < 0.5:
        return name, "any_of", pick.choices(VALUES[name], k=pick.randint(1, 4))
    ordered = name in {"whole", "decimal", "moment"}
    operator = pick.choice(["equals", "at_least", "at_most"] if ordered else ["equals"])
    return name, operator, pick.choice(VALUES[name])


def random_query(pick: random.Random) -> RecordQuery:
    start, end = sorted(pick.sample(range(7), k=2))
    return make_query(
        *(random_filter(pick) for _ in range(pick.choice([0, 1, 1, 1, 2, 2, 3]))),
        access_labels=pick.choice([["soc"], ["hr"], ["soc", "hr"]]),
        kinds=pick.choice([[], ["alert"], ["alert", "asset"]]),
        occurred_from=pick.choice([None, None, NOON + HOUR * start]),
        occurred_before=pick.choice([None, None, NOON + HOUR * end]),
        oldest_first=pick.random() < 0.5,
        limit=pick.choice([1, 3, 20, 100]),
    )


async def test_both_retrievers_answer_random_queries_the_same(app_engine: AsyncEngine) -> None:
    pick = random.Random(56)  # noqa: S311 - test data, not a secret
    records = [random_record(pick, number) for number in range(400)]
    await store(app_engine, records)
    retriever = FakeRetriever(FIELDS, records)
    with_results = 0

    for _ in range(400):
        query = random_query(pick)
        expected = await retriever.search_records(query)

        assert await search_records(app_engine, query, FIELDS) == expected, query
        assert await count_records(app_engine, query, FIELDS) == await retriever.count_records(
            query
        ), query
        with_results += bool(expected.evidence)

    # The comparison says little when most answers are empty.
    assert with_results > 200


@pytest.fixture
def statements(app_engine: AsyncEngine) -> Iterator[list[str]]:
    seen: list[str] = []

    def remember(_connection: object, _cursor: object, statement: str, *_: object) -> None:
        seen.append(statement)

    event.listen(app_engine.sync_engine, "before_cursor_execute", remember)
    yield seen
    event.remove(app_engine.sync_engine, "before_cursor_execute", remember)


async def test_every_value_is_a_parameter(app_engine: AsyncEngine, statements: list[str]) -> None:
    marks = ["markword", "markitem", "marklabel", "marksource", "markkind", "77777", "1999", "88"]
    query = make_query(
        ("word", "equals", "markword"),
        ("word", "any_of", ["markword", "markitem"]),
        ("words", "contains", "markitem"),
        ("whole", "at_least", 77777),
        ("moment", "at_least", "1999-01-01T00:00:00Z"),
        access_labels=["marklabel"],
        source="marksource",
        kinds=["markkind"],
        occurred_from=datetime(1999, 1, 1, tzinfo=UTC),
        limit=87,
    )

    await search_records(app_engine, query, FIELDS)
    await count_records(app_engine, query, FIELDS)

    # One statement for each of the two calls.
    assert len(statements) == 2
    for mark in [*marks, "'word", "'whole", "'moment"]:
        assert not any(mark in statement for statement in statements), mark


async def test_a_search_cannot_write(app_engine: AsyncEngine) -> None:
    read_only: list[object] = []

    def remember(connection: Connection, *_: object) -> None:
        read_only.append(connection.connection.driver_connection.read_only)

    event.listen(app_engine.sync_engine, "before_cursor_execute", remember)
    try:
        await search_records(app_engine, make_query(), FIELDS)
        await count_records(app_engine, make_query(), FIELDS)
    finally:
        event.remove(app_engine.sync_engine, "before_cursor_execute", remember)

    assert read_only == [True, True]
    # The same connection can write again when the search is over.
    await store(app_engine, [make_record()])


async def test_a_long_list_of_values_works(app_engine: AsyncEngine) -> None:
    await store(app_engine, [make_record(fields={"word": "word 99"})])
    query = make_query(("word", "any_of", [f"word {number}" for number in range(100)]))

    assert await count_records(app_engine, query, FIELDS) == 1


def check_error(caught: pytest.ExceptionInfo[RetrievalError], *hidden: str) -> None:
    error = caught.value
    assert (error.__cause__, error.__context__) == (None, None)
    shown = str(error) + "".join(traceback.format_exception_only(error))
    assert not any(word in shown for word in ("SELECT", "psycopg", *hidden))


SEARCHES = pytest.mark.parametrize("search", [search_records, count_records])


@SEARCHES
async def test_a_search_over_its_time_limit_is_an_error(
    owner_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    search: Callable[..., Awaitable[object]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = create_database_engine(
        app_settings.model_copy(update={"statement_timeout_seconds": 1})
    )
    query = make_query(("word", "equals", "secret"))
    try:
        async with owner_engine.begin() as other, asyncio.timeout(5):
            await other.execute(text("LOCK TABLE records IN ACCESS EXCLUSIVE MODE"))
            with caplog.at_level(logging.ERROR), pytest.raises(RetrievalError) as caught:
                await search(engine, query, FIELDS)
    finally:
        await engine.dispose()

    check_error(caught, "secret")
    assert "source='wazuh' error=QueryCanceled sqlstate=57014" in caplog.text
    assert "secret" not in caplog.text


@SEARCHES
async def test_a_server_that_does_not_answer_is_an_error(
    app_settings: DatabaseSettings, search: Callable[..., Awaitable[object]]
) -> None:
    # Port 1 answers nobody.
    engine = create_database_engine(
        app_settings.model_copy(update={"port": 1, "connect_timeout_seconds": 2})
    )
    try:
        with pytest.raises(RetrievalError) as caught:
            await search(engine, make_query(), FIELDS)
    finally:
        await engine.dispose()

    check_error(caught, app_settings.host)


@pytest.mark.parametrize("last_words", [b"BEGIN", b"ROLLBACK"])
async def test_a_server_that_goes_silent_is_an_error(
    app_settings: DatabaseSettings, monkeypatch: pytest.MonkeyPatch, last_words: bytes
) -> None:
    monkeypatch.setattr(record_search, "SEARCH_TIMEOUT_SECONDS", 1)
    goes_silent = False
    silence = asyncio.Event()
    lines: list[asyncio.StreamWriter] = []

    async def forward(source: asyncio.StreamReader, target: asyncio.StreamWriter) -> None:
        while data := await source.read(65536):
            if goes_silent and last_words in data:
                await silence.wait()
            target.write(data)

    async def connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        server = await asyncio.open_connection(app_settings.host, app_settings.port)
        lines.extend((writer, server[1]))
        await asyncio.gather(forward(reader, server[1]), forward(server[0], writer))

    middle = await asyncio.start_server(connect, "127.0.0.1", 0)
    port = middle.sockets[0].getsockname()[1]
    engine = create_database_engine(app_settings.model_copy(update={"port": port}))
    try:
        await count_records(engine, make_query(), FIELDS)
        goes_silent = True
        async with asyncio.timeout(20):
            with pytest.raises(RetrievalError) as caught:
                await count_records(engine, make_query(), FIELDS)
    finally:
        await engine.dispose()
        for line in lines:
            line.close()
        middle.close()

    check_error(caught)


async def test_no_free_connection_is_an_error(app_settings: DatabaseSettings) -> None:
    engine = create_database_engine(
        app_settings.model_copy(update={"pool_size": 1, "pool_timeout_seconds": 1})
    )
    try:
        async with engine.connect():
            with pytest.raises(RetrievalError) as caught:
                await count_records(engine, make_query(), FIELDS)
    finally:
        await engine.dispose()

    check_error(caught)


@pytest.mark.parametrize(
    ("damage", "logged"),
    [
        ("occurred_at = 'infinity'", "source='wazuh' error=DataError"),
        ("title = ''", "columns=['title']"),
        ("""fields = '{"word": null}'""", "columns=['fields']"),
        # Python refuses to read a number this long.
        ("fields = jsonb_build_object('whole', repeat('9', 5000)::numeric)", "error=ValueError"),
    ],
)
async def test_a_damaged_record_is_an_error_and_not_left_out(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    damage: str,
    logged: str,
) -> None:
    await store(app_engine, [make_record("private id"), make_record("2")])
    async with owner_engine.begin() as connection:
        await connection.execute(
            text(f"UPDATE records SET {damage} WHERE source_id = 'private id'")  # noqa: S608
        )

    with pytest.raises(RetrievalError) as caught:
        await search_records(app_engine, make_query(), FIELDS)

    check_error(caught, "private id")
    assert logged in caplog.text
    assert "private id" not in caplog.text


@pytest.mark.parametrize(
    ("query", "index"),
    [
        (make_query(limit=5), "ix_records_source_occurred_at"),
        (make_query(occurred_from=NOON, limit=5), "ix_records_source_occurred_at"),
        (
            make_query(occurred_from=NOON, oldest_first=True, limit=5),
            "ix_records_source_occurred_at",
        ),
        (make_query(("word", "equals", "word 7")), "ix_records_fields"),
        (make_query(("word", "any_of", ["word 7", "word 8"])), "ix_records_fields"),
        (make_query(("words", "contains", "word 7")), "ix_records_fields"),
    ],
)
async def test_searches_can_use_an_index(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, query: RecordQuery, index: str
) -> None:
    records = [
        make_record(
            str(number),
            occurred_at=NOON + timedelta(seconds=number),
            fields={"word": f"word {number}", "words": (f"word {number}",)},
        )
        for number in range(5000)
    ]
    async with app_engine.begin() as connection:
        await store_records(connection, records)
    async with owner_engine.execution_options(isolation_level="AUTOCOMMIT").connect() as owner:
        await owner.execute(text("VACUUM ANALYZE records"))
    plans: list[str] = []

    def explain(
        _connection: object,
        cursor: Any,  # noqa: ANN401
        statement: str,
        values: object,
        *_: object,  # noqa: ANN401
    ) -> None:
        cursor.execute(f"EXPLAIN {statement}", values)
        plans.append("\n".join(line for (line,) in cursor.fetchall()))

    event.listen(app_engine.sync_engine, "before_cursor_execute", explain)
    try:
        await search_records(app_engine, query, FIELDS)
    finally:
        event.remove(app_engine.sync_engine, "before_cursor_execute", explain)

    assert index in plans[0], plans[0]
    if index == "ix_records_source_occurred_at":
        assert "Sort" not in plans[0]
