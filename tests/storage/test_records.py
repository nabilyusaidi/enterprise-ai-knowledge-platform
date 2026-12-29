from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from app_rights import app_rights
from lock_order import FIRST, SECOND, locks_the_first_row_first
from sqlalchemy import insert, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from wazuh_samples import ALERT_RECORDS, ASSET_RECORDS

from knowledge_platform.core import Record, SourceRef
from knowledge_platform.storage import (
    delete_missing_records,
    delete_records,
    load_records,
    store_records,
)
from knowledge_platform.storage.records import records

pytestmark = pytest.mark.anyio


def make_record(source_id: str = "1", **changes: Any) -> Record:  # noqa: ANN401
    values = {
        "ref": SourceRef(source="wazuh", instance="lab", source_id=source_id),
        "kind": "alert",
        "title": "sshd: authentication failed",
        "occurred_at": datetime(2026, 12, 24, 3, 0, tzinfo=UTC),
        "access_label": "soc",
        "fields": {"rule_level": 5},
    }
    return Record(**(values | changes))


async def store(engine: AsyncEngine, *items: Record) -> int:
    async with engine.begin() as connection:
        return await store_records(connection, items)


async def stored(engine: AsyncEngine, *refs: SourceRef) -> dict[SourceRef, Record]:
    async with engine.connect() as connection:
        return await load_records(connection, refs)


async def row_versions(engine: AsyncEngine) -> list[tuple]:
    """Return a value per row that changes whenever the row is written."""
    async with engine.connect() as connection:
        found = await connection.execute(text("SELECT id, xmin::text FROM records ORDER BY id"))
        return [tuple(row) for row in found]


async def test_every_alert_and_asset_comes_back_unchanged(app_engine: AsyncEngine) -> None:
    items = ALERT_RECORDS + ASSET_RECORDS
    assert len(ALERT_RECORDS) == 110

    assert await store(app_engine, *items) == len(items)

    assert await stored(app_engine, *(item.ref for item in items)) == {
        item.ref: item for item in items
    }


async def test_every_kind_of_value_comes_back_unchanged(app_engine: AsyncEngine) -> None:
    record = make_record(
        fields={
            "true": True,
            "one": 1,
            "one_point": 1.0,
            "small": 1e-300,
            "large": 1e16,
            "larger": 1.5e300,
            "lowest": -(2**63),
            "highest": 2**63 - 1,
            "none": (),
            "texts": ("a", 'quote " \\ and é 🙂', ""),
            "text": "line\nbreak\x1b",
        }
    )
    await store(app_engine, record)

    fields = (await stored(app_engine, record.ref))[record.ref].fields

    assert fields == record.fields
    assert {name: type(value) for name, value in fields.items()} == {
        name: type(value) for name, value in record.fields.items()
    }


async def test_storing_the_same_record_again_writes_nothing(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_record(fields={"a": 1, "b": 2}))
    before = await row_versions(app_engine)

    assert await store(app_engine, make_record(fields={"b": 2, "a": 1})) == 0

    assert await row_versions(app_engine) == before
    assert len(before) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "event"},
        {"title": "other"},
        {"access_label": "admins"},
        {"occurred_at": datetime(2026, 12, 24, 3, 1, tzinfo=UTC)},
        {"occurred_at": None},
        {"fields": {"rule_level": 6}},
        {"fields": {"rule_level": 5.0}},
        {"fields": {}},
    ],
    ids=str,
)
async def test_a_changed_record_replaces_the_old_one(
    app_engine: AsyncEngine, change: dict[str, object]
) -> None:
    await store(app_engine, make_record("other"), make_record())
    changed = make_record(**change)

    assert await store(app_engine, changed) == 1

    assert await stored(app_engine, changed.ref) == {changed.ref: changed}
    assert len(await row_versions(app_engine)) == 2


async def test_two_instances_can_use_the_same_id(app_engine: AsyncEngine) -> None:
    lab = make_record()
    office = make_record(
        ref=SourceRef(source="wazuh", instance="office", source_id="1"), title="other"
    )

    await store(app_engine, lab, office)

    assert await stored(app_engine, lab.ref, office.ref) == {lab.ref: lab, office.ref: office}


async def test_the_last_copy_in_a_batch_counts(app_engine: AsyncEngine) -> None:
    last = make_record(title="last")

    assert await store(app_engine, make_record(title="first"), last) == 1

    assert await stored(app_engine, last.ref) == {last.ref: last}


async def test_stores_more_rows_than_a_statement_has_parameters(app_engine: AsyncEngine) -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    items = [make_record(str(n), occurred_at=start + timedelta(seconds=n)) for n in range(70_000)]

    assert await store(app_engine, *items) == len(items)
    async with app_engine.begin() as connection:
        assert await delete_records(connection, (item.ref for item in items)) == len(items)


async def test_a_failure_halfway_stores_nothing(app_engine: AsyncEngine) -> None:
    # Skips the checks of the type, as a fault in the platform could.
    broken = make_record("2").model_copy()
    object.__setattr__(broken, "access_label", "Not A Label")

    with pytest.raises(IntegrityError):
        await store(app_engine, make_record("1"), broken, make_record("3"))

    assert await row_versions(app_engine) == []


async def test_the_caller_decides_when_to_commit(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        await store_records(connection, [make_record()])
        await connection.rollback()

    assert await row_versions(app_engine) == []


async def test_deletes_only_the_records_named(app_engine: AsyncEngine) -> None:
    kept, gone = make_record("1"), make_record("2")
    missing = SourceRef(source="wazuh", instance="office", source_id="1")
    await store(app_engine, kept, gone)

    async with app_engine.begin() as connection:
        assert await delete_records(connection, [gone.ref, missing]) == 1

    assert await stored(app_engine, kept.ref, gone.ref) == {kept.ref: kept}


async def test_an_empty_batch_does_nothing(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_record())

    async with app_engine.begin() as connection:
        assert await store_records(connection, []) == 0
        assert await load_records(connection, []) == {}
        assert await delete_records(connection, []) == 0

    assert len(await row_versions(app_engine)) == 1


@pytest.mark.parametrize("label", [None, "", "SOC", "1soc", "soc team", "soc\n", "a" * 64])
async def test_the_database_refuses_a_bad_access_label(
    app_engine: AsyncEngine, label: str | None
) -> None:
    row = {
        "source": "wazuh",
        "instance": "lab",
        "source_id": "1",
        "kind": "alert",
        "title": "title",
        "fields": {},
        "content_hash": b"",
    }

    async with app_engine.begin() as connection:
        await connection.execute(insert(records).values(**row, access_label="a" * 63))
        with pytest.raises(IntegrityError):
            await connection.execute(
                insert(records).values(**(row | {"source_id": "2"}), access_label=label)
            )


async def test_the_table_has_its_two_search_indexes(owner_engine: AsyncEngine) -> None:
    async with owner_engine.connect() as connection:
        found = await connection.execute(
            text("SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'records'")
        )
        indexes = {row.indexname: row.indexdef for row in found}

    assert "gin (fields jsonb_path_ops)" in indexes["ix_records_fields"]
    assert (
        "(source, occurred_at DESC NULLS LAST, id DESC)"
        in indexes["ix_records_source_occurred_at"]
    )


async def test_the_app_account_cannot_empty_the_table(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied for table records"):
            await connection.execute(text("TRUNCATE records"))


async def test_an_error_does_not_show_the_content(app_engine: AsyncEngine) -> None:
    broken = make_record(fields={"log": "secret-value"}, title="secret-value").model_copy()
    object.__setattr__(broken, "access_label", "Not A Label")

    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError, match="ck_records_access_label") as caught:
            await store_records(connection, [broken])

    assert "secret-value" not in str(caught.value)
    assert "secret-value" not in str(caught.value.orig)


async def test_the_app_account_has_only_the_rights_it_needs(owner_engine: AsyncEngine) -> None:
    changeable = ("kind", "title", "access_label", "occurred_at", "fields", "content_hash")

    async with owner_engine.connect() as connection:
        rights = await app_rights(connection, "records")

    assert rights == {"SELECT", "INSERT", "DELETE"} | {f"UPDATE ({name})" for name in changeable}


@pytest.mark.parametrize(("name", "limit"), [("source", 63), ("instance", 63), ("source_id", 512)])
async def test_the_database_limits_the_parts_of_a_ref(
    app_engine: AsyncEngine, name: str, limit: int
) -> None:
    row = {
        "source": "wazuh",
        "instance": "lab",
        "source_id": "1",
        "kind": "alert",
        "title": "title",
        "access_label": "soc",
        "fields": {},
        "content_hash": b"",
    }

    async with app_engine.connect() as connection:
        await connection.execute(insert(records).values(row | {name: "a" * limit}))
        with pytest.raises(IntegrityError, match="ck_records_ref_lengths"):
            await connection.execute(insert(records).values(row | {name: "a" * (limit + 1)}))


async def test_the_longest_ref_fits_in_the_index(app_engine: AsyncEngine) -> None:
    # Four bytes per character, and too varied to be stored in less space.
    letters = "".join(chr(0x20000 + number * 7919 % 40_000) for number in range(638))
    ref = SourceRef(source=letters[:63], instance=letters[63:126], source_id=letters[126:])
    record = make_record(ref=ref)

    await store(app_engine, record)

    assert await stored(app_engine, ref) == {ref: record}


@pytest.mark.parametrize("action", ["store", "delete"])
async def test_rows_are_locked_in_the_same_order_every_time(
    app_engine: AsyncEngine, action: str
) -> None:
    # Stored and named in the wrong order. Two batches that lock the same rows in different
    # orders would block each other for ever.
    items = [make_record(SECOND), make_record(FIRST)]
    for item in items:
        await store(app_engine, item)

    async def run(connection: AsyncConnection) -> None:
        if action == "store":
            await store_records(connection, items)
        else:
            await delete_records(connection, [item.ref for item in items])

    assert await locks_the_first_row_first(app_engine, records, run)


async def test_deletes_the_records_that_are_missing_from_the_list(app_engine: AsyncEngine) -> None:
    kept, gone = make_record("1"), make_record("2")
    others = [
        make_record(ref=SourceRef(source="wazuh", instance="office", source_id="2")),
        make_record(ref=SourceRef(source="assets", instance="lab", source_id="2")),
    ]
    await store(app_engine, kept, gone, *others)

    async with app_engine.begin() as connection:
        removed = await delete_missing_records(connection, "wazuh", "lab", {"1", "never stored"})

    assert removed == 1
    refs = [item.ref for item in (kept, gone, *others)]
    assert set(await stored(app_engine, *refs)) == set(refs) - {gone.ref}


async def test_an_empty_list_never_deletes_everything(app_engine: AsyncEngine) -> None:
    async with app_engine.begin() as connection:
        with pytest.raises(ValueError, match="kept is empty"):
            await delete_missing_records(connection, "wazuh", "lab", frozenset())


async def test_missing_rows_are_locked_in_the_same_order(app_engine: AsyncEngine) -> None:
    for item in (make_record(SECOND), make_record(FIRST)):
        await store(app_engine, item)

    async def run(connection: AsyncConnection) -> None:
        await delete_missing_records(connection, "wazuh", "lab", {"kept"})

    assert await locks_the_first_row_first(app_engine, records, run)
