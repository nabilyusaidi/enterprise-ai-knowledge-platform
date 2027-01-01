import asyncio
from collections.abc import Iterable
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from wazuh_samples import ALERT_RECORDS, RUNBOOK_DOCUMENTS

from knowledge_platform.connectors import MappedPage, PageStore, StoredPage, read_source
from knowledge_platform.core import (
    Document,
    PackSource,
    PositionMovedError,
    RawItem,
    Record,
    SourceRef,
)
from knowledge_platform.ingestion import DatabasePageStore, page_store
from knowledge_platform.packs.wazuh.file_connector import FileConnector, FileItem
from knowledge_platform.storage import ClaimLostError, load_records

pytestmark = pytest.mark.anyio

STEP_TIMEOUT_SECONDS = 5
FIRST, SECOND, THIRD = ALERT_RECORDS[:3]


def make_page(*items: Record, **changes: Any) -> MappedPage:  # noqa: ANN401
    values = {
        "source": "wazuh",
        "instance": "lab",
        "item_type": Record,
        "items": items,
        "deleted": (),
        "expected": None,
        "cursor": "1",
    }
    return MappedPage(**(values | changes))


def make_store(engine: AsyncEngine, **options: Any) -> DatabasePageStore:  # noqa: ANN401
    return DatabasePageStore(engine, **options)


async def lose_claim(_connection: AsyncConnection) -> None:
    raise ClaimLostError


async def stored_refs(engine: AsyncEngine, items: Iterable[Record] = ALERT_RECORDS) -> set:
    async with engine.connect() as connection:
        return set(await load_records(connection, [item.ref for item in items]))


async def test_a_page_and_its_position_are_saved_together(app_engine: AsyncEngine) -> None:
    store: PageStore = make_store(app_engine)

    changed = await store.store_page(make_page(FIRST, SECOND))

    assert changed == StoredPage(changed=2)
    assert await stored_refs(app_engine) == {FIRST.ref, SECOND.ref}
    assert await store.load_position("wazuh", "lab") == "1"


async def test_deleted_items_go_and_count_as_changes(app_engine: AsyncEngine) -> None:
    store = make_store(app_engine)
    await store.store_page(make_page(FIRST, SECOND))

    changed = await store.store_page(
        make_page(THIRD, deleted=(FIRST.ref,), expected="1", cursor="2")
    )

    assert changed == StoredPage(changed=2)
    assert await stored_refs(app_engine) == {SECOND.ref, THIRD.ref}


async def test_documents_are_refused_and_nothing_is_kept(app_engine: AsyncEngine) -> None:
    store = make_store(app_engine)
    page = make_page(source="runbooks", item_type=Document, items=RUNBOOK_DOCUMENTS[:1])

    with pytest.raises(TypeError, match="only records"):
        await store.store_page(page)
    with pytest.raises(TypeError, match="only records"):
        await store.remove_missing("runbooks", "lab", Document, set(), expected=None)

    assert await store.load_position("runbooks", "lab") is None


async def test_a_position_that_an_older_version_saved_is_still_valid(
    app_engine: AsyncEngine,
) -> None:
    """The exact text is fixed here. Another form would read every source again, or stop it."""
    content = {"type": "machine", "name": "web-01"}
    connector = FileConnector(
        source="assets",
        instance="lab",
        read=lambda: [FileItem(source_id="machine:web-01", where="line 2", content=content)],
    )
    saved = (
        '{"version":1,"items":{"machine:web-01":'
        '"2c6f611bf921b122ce8ef6f83c9bb9ebf3ad10a8849a339a5067254770f9f3db"}}'
    )
    async with app_engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO connector_positions (source, instance, cursor)"
                " VALUES ('assets', 'lab', :cursor)"
            ),
            {"cursor": saved},
        )
    source = PackSource(source="assets", item_type=Record, mapping=_must_not_run)

    result = await read_source(connector, source, make_store(app_engine))

    assert (result.stored, result.skipped) == (0, 0)
    assert await make_store(app_engine).load_position("assets", "lab") == saved


def _must_not_run(_raw: RawItem) -> Record:
    pytest.fail("an unchanged item was read again")


async def test_a_crash_before_the_end_loses_and_repeats_nothing(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = make_store(app_engine)
    await store.store_page(make_page(FIRST))
    page = make_page(SECOND, THIRD, expected="1", cursor="2")

    async def crash(*_: object) -> int:
        raise RuntimeError

    # The records are written by then, and the deletions are not.
    with monkeypatch.context() as patch:
        patch.setattr(page_store, "delete_records", crash)
        with pytest.raises(RuntimeError):
            await store.store_page(page)
    after_crash = (await stored_refs(app_engine), await store.load_position("wazuh", "lab"))
    await store.store_page(page)

    assert after_crash == ({FIRST.ref}, "1")
    assert await store.load_position("wazuh", "lab") == "2"
    async with app_engine.connect() as connection:
        assert await connection.scalar(text("SELECT count(*) FROM records")) == 3


@pytest.mark.parametrize("position", [None, "1"])
async def test_only_one_of_two_readers_of_a_source_stores_its_page(
    app_engine: AsyncEngine, position: str | None
) -> None:
    if position is not None:
        await make_store(app_engine).store_page(make_page(cursor=position))
    has_stored, may_commit = asyncio.Event(), asyncio.Event()

    async def wait(_connection: AsyncConnection) -> None:
        has_stored.set()
        await may_commit.wait()

    async def read_second() -> None:
        await has_stored.wait()
        asyncio.get_running_loop().call_later(0.2, may_commit.set)
        # The same items in another order. They would block each other without the position.
        page = make_page(THIRD, SECOND, FIRST, expected=position, cursor="b")
        await make_store(app_engine).store_page(page)

    async with asyncio.timeout(STEP_TIMEOUT_SECONDS):
        results = await asyncio.gather(
            make_store(app_engine, keep_claim=wait).store_page(
                make_page(FIRST, SECOND, expected=position, cursor="a")
            ),
            read_second(),
            return_exceptions=True,
        )

    assert results[0] == StoredPage(changed=2)
    assert isinstance(results[1], PositionMovedError)
    assert await stored_refs(app_engine) == {FIRST.ref, SECOND.ref}
    assert await make_store(app_engine).load_position("wazuh", "lab") == "a"


async def test_a_lost_claim_keeps_nothing_of_the_page(app_engine: AsyncEngine) -> None:
    store = make_store(app_engine, keep_claim=lose_claim)

    with pytest.raises(ClaimLostError):
        await store.store_page(make_page(FIRST))

    assert await stored_refs(app_engine) == set()
    assert await store.load_position("wazuh", "lab") is None


@pytest.mark.parametrize("cursor", [None, "1"])
async def test_a_page_that_does_not_move_the_position_still_checks_it(
    app_engine: AsyncEngine, cursor: str | None
) -> None:
    store = make_store(app_engine)
    await store.store_page(make_page())

    await store.store_page(make_page(FIRST, expected="1", cursor=cursor))
    with pytest.raises(PositionMovedError):
        await store.store_page(make_page(SECOND, expected=cursor and "0", cursor=cursor and "0"))

    assert await stored_refs(app_engine) == {FIRST.ref}
    assert await store.load_position("wazuh", "lab") == "1"


async def test_missing_items_are_removed_from_this_source_only(app_engine: AsyncEngine) -> None:
    store = make_store(app_engine)
    ref = SourceRef(source="wazuh", instance="office", source_id=SECOND.ref.source_id)
    elsewhere = SECOND.model_copy(update={"ref": ref})
    await store.store_page(make_page(FIRST, SECOND))
    await store.store_page(make_page(elsewhere, instance="office"))

    removed = await store.remove_missing(
        "wazuh", "lab", Record, {FIRST.ref.source_id}, expected="1"
    )

    assert removed == 1
    assert await stored_refs(app_engine, [FIRST, SECOND, elsewhere]) == {FIRST.ref, ref}


async def test_a_lost_claim_removes_nothing(app_engine: AsyncEngine) -> None:
    await make_store(app_engine).store_page(make_page(FIRST, SECOND))
    store = make_store(app_engine, keep_claim=lose_claim)

    with pytest.raises(ClaimLostError):
        await store.remove_missing("wazuh", "lab", Record, {FIRST.ref.source_id}, expected="1")

    assert await stored_refs(app_engine) == {FIRST.ref, SECOND.ref}


async def test_nothing_is_removed_when_another_reader_stored_an_item_since(
    app_engine: AsyncEngine,
) -> None:
    store = make_store(app_engine)
    await store.store_page(make_page(FIRST))
    await store.store_page(make_page(SECOND, expected="1", cursor="2"))

    with pytest.raises(PositionMovedError):
        await store.remove_missing("wazuh", "lab", Record, {FIRST.ref.source_id}, expected="1")

    assert await stored_refs(app_engine) == {FIRST.ref, SECOND.ref}
