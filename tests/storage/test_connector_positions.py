import pytest
from app_rights import app_rights
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.core import CheckpointStore, PositionMovedError
from knowledge_platform.storage import DatabaseCheckpointStore
from knowledge_platform.storage.connector_positions import connector_positions

pytestmark = pytest.mark.anyio


async def _save(
    engine: AsyncEngine, source: str, instance: str, cursor: str, expected: str | None = None
) -> None:
    async with engine.begin() as connection:
        await DatabaseCheckpointStore(connection).save(source, instance, cursor, expected=expected)


async def _load(engine: AsyncEngine, source: str, instance: str) -> str | None:
    async with engine.connect() as connection:
        store: CheckpointStore = DatabaseCheckpointStore(connection)
        return await store.load(source, instance)


async def test_a_connector_that_never_ran_has_no_position(app_engine: AsyncEngine) -> None:
    assert await _load(app_engine, "wazuh", "lab") is None


async def test_returns_the_saved_position(app_engine: AsyncEngine) -> None:
    await _save(app_engine, "wazuh", "lab", "page 1")

    assert await _load(app_engine, "wazuh", "lab") == "page 1"


async def test_saving_again_replaces_the_position_and_its_time(app_engine: AsyncEngine) -> None:
    saved_at = select(connector_positions.c.updated_at)
    await _save(app_engine, "wazuh", "lab", "page 1")
    async with app_engine.connect() as connection:
        first = (await connection.execute(saved_at)).scalar_one()

    await _save(app_engine, "wazuh", "lab", "page 2", "page 1")

    assert await _load(app_engine, "wazuh", "lab") == "page 2"
    async with app_engine.connect() as connection:
        assert (await connection.execute(saved_at)).scalar_one() > first


async def test_positions_are_kept_per_source_and_instance(app_engine: AsyncEngine) -> None:
    await _save(app_engine, "wazuh", "lab", "a")
    await _save(app_engine, "wazuh", "office", "b")
    await _save(app_engine, "runbooks", "lab", "c")
    await _save(app_engine, "wazuh", "lab", "a2", "a")

    assert await _load(app_engine, "wazuh", "lab") == "a2"
    assert await _load(app_engine, "wazuh", "office") == "b"
    assert await _load(app_engine, "runbooks", "lab") == "c"


async def test_the_position_does_not_move_when_storing_the_page_fails(
    app_engine: AsyncEngine,
) -> None:
    await _save(app_engine, "wazuh", "lab", "page 1")

    async def store_page() -> None:
        async with app_engine.begin() as connection:
            # Saved first on purpose: the order inside the transaction must not matter.
            await DatabaseCheckpointStore(connection).save(
                "wazuh", "lab", "page 2", expected="page 1"
            )
            await connection.execute(text("SELECT 1 / 0"))

    with pytest.raises(DBAPIError, match="DivisionByZero"):
        await store_page()

    assert await _load(app_engine, "wazuh", "lab") == "page 1"


async def test_saving_does_not_commit_by_itself(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        await DatabaseCheckpointStore(connection).save("wazuh", "lab", "page 1", expected=None)
        assert await _load(app_engine, "wazuh", "lab") is None
        await connection.rollback()

    assert await _load(app_engine, "wazuh", "lab") is None


async def test_the_app_account_has_only_the_rights_it_needs(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        rights = await app_rights(connection, "connector_positions")

    # No DELETE, and no change of source or instance: a position is replaced, never removed.
    assert rights == {
        "SELECT",
        "INSERT (source)",
        "INSERT (instance)",
        "INSERT (cursor)",
        "UPDATE (cursor)",
        "UPDATE (updated_at)",
    }


@pytest.mark.parametrize("expected", [None, "page 0"])
async def test_a_position_that_moved_is_not_overwritten(
    app_engine: AsyncEngine, expected: str | None
) -> None:
    await _save(app_engine, "wazuh", "lab", "page 1")

    with pytest.raises(PositionMovedError):
        await _save(app_engine, "wazuh", "lab", "page 2", expected)

    assert await _load(app_engine, "wazuh", "lab") == "page 1"


async def test_a_position_that_was_expected_but_never_saved_is_refused(
    app_engine: AsyncEngine,
) -> None:
    with pytest.raises(PositionMovedError):
        await _save(app_engine, "wazuh", "lab", "page 2", "page 1")

    assert await _load(app_engine, "wazuh", "lab") is None


@pytest.mark.parametrize("saved", [None, "page 1"])
async def test_a_check_accepts_only_the_saved_position(
    app_engine: AsyncEngine, saved: str | None
) -> None:
    if saved is not None:
        await _save(app_engine, "wazuh", "lab", saved)

    async with app_engine.begin() as connection:
        store = DatabaseCheckpointStore(connection)
        await store.check("wazuh", "lab", expected=saved)
        with pytest.raises(PositionMovedError):
            await store.check("wazuh", "lab", expected="other")
