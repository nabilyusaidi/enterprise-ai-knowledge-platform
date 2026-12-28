import logging
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as StillRunningError

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.storage import DatabaseSettings, metadata
from knowledge_platform.storage import migrate as migrate_module
from knowledge_platform.storage.database import database_url
from knowledge_platform.storage.migrate import main, migrate

RUN_TIMEOUT_SECONDS = 30
CATALOG = text(
    """
    SELECT relname, relkind::text, relacl::text, xmin::text
    FROM pg_class WHERE relnamespace = 'public'::regnamespace
    UNION ALL
    SELECT version_num, 'version', NULL, xmin::text FROM alembic_version
    ORDER BY 1, 2
    """
)


@pytest.mark.anyio
async def test_tables_in_the_code_match_the_migrations(owner_engine: AsyncEngine) -> None:
    def differences(connection: Connection) -> list[object]:
        return compare_metadata(MigrationContext.configure(connection), metadata)

    async with owner_engine.connect() as connection:
        assert await connection.run_sync(differences) == []


@pytest.mark.anyio
async def test_a_second_run_changes_nothing(
    owner_engine: AsyncEngine, owner_settings: DatabaseSettings
) -> None:
    async with owner_engine.connect() as connection:
        before = (await connection.execute(CATALOG)).all()

    migrate(owner_settings)

    async with owner_engine.connect() as connection:
        assert (await connection.execute(CATALOG)).all() == before


def test_two_runs_at_the_same_time_both_succeed(empty_database: DatabaseSettings) -> None:
    # Separate processes, as in real use: Alembic keeps its state in one place per process.
    runs = [
        subprocess.Popen(  # noqa: S603 - starts our own module
            [sys.executable, "-m", "knowledge_platform.storage.migrate"],
            env=os.environ | {"DATABASE_NAME": empty_database.name},
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    messages = [run.communicate(timeout=RUN_TIMEOUT_SECONDS)[1] for run in runs]

    assert [run.returncode for run in runs] == [0, 0], messages
    assert sum("Running upgrade" in message for message in messages) == 1


def test_does_not_wait_long_for_a_busy_table(
    monkeypatch: pytest.MonkeyPatch, owner_settings: DatabaseSettings
) -> None:
    monkeypatch.setattr(migrate_module, "LOCK_TIMEOUT_SECONDS", 1)
    with create_engine(database_url(owner_settings)).begin() as other:
        other.execute(text("LOCK TABLE alembic_version IN ACCESS EXCLUSIVE MODE"))
        with pytest.raises(OperationalError) as caught:
            migrate(owner_settings)

    assert type(caught.value.orig).__name__ == "LockNotAvailable"


def test_waits_longer_for_another_migration_to_finish(
    monkeypatch: pytest.MonkeyPatch, owner_settings: DatabaseSettings
) -> None:
    monkeypatch.setattr(migrate_module, "LOCK_TIMEOUT_SECONDS", 1)
    with ThreadPoolExecutor() as pool:
        with create_engine(database_url(owner_settings)).begin() as other:
            other.execute(text("SELECT pg_advisory_xact_lock(54420001)"))
            waiting = pool.submit(migrate, owner_settings)
            with pytest.raises(StillRunningError):
                waiting.result(timeout=2)

        waiting.result(timeout=RUN_TIMEOUT_SECONDS)


def test_the_command_reports_success(
    monkeypatch: pytest.MonkeyPatch, owner_settings: DatabaseSettings
) -> None:
    monkeypatch.setenv("DATABASE_NAME", owner_settings.name)

    assert main() == 0


def test_the_command_stops_when_a_setting_is_missing(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("DATABASE_OWNER_PASSWORD", "secret-value")
    monkeypatch.delenv("DATABASE_HOST", raising=False)

    with caplog.at_level(logging.ERROR):
        assert main() == 1

    assert "DATABASE_HOST: is missing" in caplog.text
    assert "secret-value" not in caplog.text


def test_the_command_stops_when_the_server_does_not_answer(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    for name, value in {
        "DATABASE_HOST": "127.0.0.1",
        "DATABASE_PORT": "1",
        "DATABASE_NAME": "knowledge",
        "DATABASE_OWNER_PASSWORD": "secret-value",
        "DATABASE_CONNECT_TIMEOUT_SECONDS": "2",
    }.items():
        monkeypatch.setenv(name, value)

    with caplog.at_level(logging.ERROR):
        assert main() == 1

    assert "The migration stopped" in caplog.text
    assert "secret-value" not in caplog.text
