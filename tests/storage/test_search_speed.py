"""Shows that searches read few rows of a large table: the plans use the indexes.

Times differ from machine to machine, so the tests look at the plan and at the number of rows read.
"""

import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import NullPool, create_engine, event, text
from sqlalchemy.ext.asyncio import AsyncEngine
from wazuh_samples import ALERTS

from knowledge_platform.core import (
    FieldList,
    FieldSpec,
    FieldType,
    Record,
    RecordQuery,
    SourceRef,
)
from knowledge_platform.storage import (
    DatabaseAccount,
    DatabaseSettings,
    count_records,
    create_database_engine,
    load_database_settings,
    search_records,
    store_records,
)
from knowledge_platform.storage.database import connection_arguments, database_url

pytestmark = pytest.mark.anyio

ROWS = 500_000
# One big step can use up the memory of the test server.
ROWS_PER_STEP = 50_000
FIELD_INDEX = "ix_records_fields"
TIME_INDEX = "ix_records_source_occurred_at"
ALERT_FIELDS = ALERTS.field_list
NOW = datetime(2026, 12, 29, tzinfo=UTC)
ATTACKER = "203.0.113.7"
FILL_TIMEOUT_SECONDS = 300

# 90 days of records, stored in the order they happened. Four of five are alerts, one in twenty has
# no time, and one in ten has another access label. A few rules and machines cause most alerts.
# One address in the network is in a quarter of the records, and the attacker is in 200.
FILL = text(
    """
    INSERT INTO records
        (source, instance, source_id, kind, title, access_label, occurred_at, fields, content_hash)
    SELECT
        CASE WHEN n % 5 = 0 THEN 'tickets' ELSE 'wazuh' END,
        'lab', n::text, 'alert', 'A title',
        CASE WHEN n % 10 = 3 THEN 'hr' ELSE 'soc' END,
        CASE WHEN n % 20 <> 7
            THEN CAST(:now AS timestamptz) - (:rows - n) * (interval '90 days' / :rows) END,
        jsonb_strip_nulls(jsonb_build_object(
            'rule_id', (5000 + floor(power(random(), 3) * 300))::int::text,
            'rule_level', floor(random() * 13)::int,
            'rule_groups', jsonb_build_array('syslog', 'group-' || floor(random() * 30)::int),
            'activity', (ARRAY['login_failed', 'login_failed', 'login_failed', 'session_opened',
                'session_closed', 'file_changed', 'login_succeeded']
                )[1 + floor(random() * 7)::int],
            'machine', CASE WHEN n < :rows / 3 AND n % 5 = 1 THEN 'host-retired'
                ELSE 'host-' || floor(power(random(), 2) * 50)::int END,
            'source_ip', CASE
                WHEN n % 2500 = 1 THEN :attacker
                WHEN n % 4 = 1 THEN '10.0.0.1'
                WHEN n % 4 = 2 THEN '10.0.' || floor(random() * 20)::int || '.'
                    || floor(random() * 250)::int END,
            'account', 'user-' || floor(random() * 400)::int,
            'log', repeat(md5(n::text), 3)
        )),
        ''
    FROM generate_series(:first, :last) AS n
    """
)


@pytest.fixture(scope="module")
def large_table(own_database: DatabaseSettings) -> DatabaseSettings:
    """Settings of the app account, for a database with 500,000 records."""
    engine = create_engine(
        database_url(own_database),
        poolclass=NullPool,
        connect_args=connection_arguments(
            own_database, statement_timeout_seconds=FILL_TIMEOUT_SECONDS
        ),
    )
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        # The same rows in every run.
        connection.execute(text("SELECT setseed(0.42)"))
        for first in range(1, ROWS + 1, ROWS_PER_STEP):
            step = {"first": first, "last": first + ROWS_PER_STEP - 1}
            connection.execute(FILL, step | {"rows": ROWS, "now": NOW, "attacker": ATTACKER})
        connection.execute(text("VACUUM ANALYZE records"))
    return load_database_settings(os.environ, DatabaseAccount.APP).model_copy(
        update={"name": own_database.name}
    )


@pytest.fixture
async def engine(large_table: DatabaseSettings) -> AsyncIterator[AsyncEngine]:
    engine = create_database_engine(large_table)
    yield engine
    await engine.dispose()


type Search = Callable[[AsyncEngine, RecordQuery, FieldList], Awaitable[object]]


async def explain(
    engine: AsyncEngine, search: Search, query: RecordQuery, field_list: FieldList = ALERT_FIELDS
) -> list[dict[str, Any]]:
    """Run a search and return every step of its plan, with the numbers PostgreSQL measured."""
    plans: list[dict[str, Any]] = []

    def explain_first(
        _connection: object,
        cursor: Any,  # noqa: ANN401
        statement: str,
        values: object,
        *_: object,
    ) -> None:
        cursor.execute(f"EXPLAIN (ANALYZE, FORMAT JSON) {statement}", values)
        plans.append(cursor.fetchone()[0][0]["Plan"])

    event.listen(engine.sync_engine, "before_cursor_execute", explain_first)
    try:
        await search(engine, query, field_list)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", explain_first)
    [plan] = plans
    return list(_steps(plan))


def _steps(step: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield step
    for part in step.get("Plans", []):
        yield from _steps(part)


def rows_read(steps: list[dict[str, Any]]) -> float:
    """Count the rows read from the table, also those that were read and did not match."""
    return sum(
        step["Actual Loops"]
        * (
            step["Actual Rows"]
            + step.get("Rows Removed by Filter", 0)
            + step.get("Rows Removed by Index Recheck", 0)
        )
        for step in steps
        if step["Node Type"].endswith("Scan") and step["Node Type"] != "Bitmap Index Scan"
    )


def check_plan(steps: list[dict[str, Any]], index: str) -> None:
    assert index in {step.get("Index Name") for step in steps}, steps
    assert "Seq Scan" not in {step["Node Type"] for step in steps}, steps
    # A count has to read all its matches. For the most common values those are some thousands.
    assert rows_read(steps) < ROWS / 40, steps


def ask(*filters: tuple[str, object], **changes: object) -> RecordQuery:
    values = {
        "source": "wazuh",
        "access_labels": {"soc"},
        "filters": [
            {"field": name, "operator": "equals", "value": value} for name, value in filters
        ],
        "limit": 100,
    }
    return RecordQuery.model_validate(values | changes)


MONTH_AGO = NOW - timedelta(days=30)
ALERT_TIME = NOW - timedelta(days=9)


# The numbers are those of the investigation checklist in docs/architecture.md.
@pytest.mark.parametrize(
    ("search", "query", "index"),
    [
        pytest.param(
            search_records,
            ask(("source_ip", ATTACKER), occurred_from=MONTH_AGO),
            FIELD_INDEX,
            id="check 1, one address in 30 days",
        ),
        # So many alerts have this address that the newest 100 are found faster by time.
        pytest.param(
            search_records,
            ask(("source_ip", "10.0.0.1"), occurred_from=MONTH_AGO),
            TIME_INDEX,
            id="check 1, a very common address",
        ),
        pytest.param(
            count_records,
            ask(("rule_id", "5100"), ("machine", "host-20"), occurred_from=MONTH_AGO),
            FIELD_INDEX,
            id="check 3, count a rule on a machine in 30 days",
        ),
        pytest.param(
            count_records,
            ask(("rule_id", "5000"), ("machine", "host-0"), occurred_from=MONTH_AGO),
            FIELD_INDEX,
            id="check 3, the most common rule and machine",
        ),
        pytest.param(
            search_records,
            ask(
                ("source_ip", ATTACKER),
                ("activity", "login_succeeded"),
                occurred_from=ALERT_TIME,
            ),
            FIELD_INDEX,
            id="check 5, a login from the address after the alert",
        ),
        pytest.param(
            search_records,
            ask(
                ("machine", "host-0"),
                occurred_from=ALERT_TIME,
                occurred_before=ALERT_TIME + timedelta(minutes=60),
            ),
            TIME_INDEX,
            id="check 6, one machine in the next 60 minutes",
        ),
        pytest.param(
            search_records,
            ask(
                ("machine", "host-0"),
                ("activity", "session_opened"),
                occurred_from=ALERT_TIME,
                occurred_before=ALERT_TIME + timedelta(minutes=60),
            ),
            TIME_INDEX,
            id="check 6, one activity on that machine",
        ),
    ],
)
async def test_the_checklist_searches_use_an_index(
    engine: AsyncEngine, search: Search, query: RecordQuery, index: str
) -> None:
    # A search without a match would prove little.
    assert await count_records(engine, query, ALERT_FIELDS) > 0

    check_plan(await explain(engine, search, query), index)


async def test_newest_first_reads_the_time_index_without_sorting(engine: AsyncEngine) -> None:
    steps = await explain(engine, search_records, ask())

    check_plan(steps, TIME_INDEX)
    assert not any("Sort" in step["Node Type"] for step in steps)


async def test_a_new_field_needs_only_a_line_in_the_field_list(engine: AsyncEngine) -> None:
    field_list = FieldList(
        specs=(
            *ALERT_FIELDS.specs,
            FieldSpec(
                name="vpn_gateway",
                type=FieldType.TEXT,
                description="Gateway of the VPN",
                filterable=True,
            ),
        )
    )
    record = Record(
        ref=SourceRef(source="wazuh", instance="lab", source_id="with a new field"),
        kind="alert",
        title="A title",
        occurred_at=NOW,
        access_label="soc",
        fields={"vpn_gateway": "gateway-1"},
    )
    # The app account stores it, and that account cannot change a table or add an index.
    async with engine.begin() as connection:
        await store_records(connection, [record])
    query = ask(("vpn_gateway", "gateway-1"))

    found = await search_records(engine, query, field_list)

    assert [item.record for item in found.evidence] == [record]
    check_plan(await explain(engine, search_records, query, field_list), FIELD_INDEX)
