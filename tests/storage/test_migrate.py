import logging
import os
import shutil
import subprocess
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as StillRunningError
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.util import CommandError
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.exc import DBAPIError, OperationalError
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
    # Nothing uses these tables any more. A later migration drops them.
    unused = {"documents", "chunks"}

    def is_used(name: str | None, kind: str, _parents: object) -> bool:
        return kind != "table" or name not in unused

    def differences(connection: Connection) -> list[object]:
        context = MigrationContext.configure(connection, opts={"include_name": is_used})
        return compare_metadata(context, metadata)

    async with owner_engine.connect() as connection:
        assert await connection.run_sync(differences) == []
    assert not unused & set(metadata.tables)


def test_a_document_without_embeddings_survives_the_migration(
    empty_database: DatabaseSettings,
) -> None:
    migrate(empty_database, revision="0006")
    engine = create_engine(database_url(empty_database))
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO documents (source, instance, source_id, kind, title, access_label,"
                " updated_at, text, metadata, content_hash, chunks_hash) VALUES ('runbooks',"
                " 'samples', 'a.md', 'runbook', 'A', 'soc', now(), 'whole', '{}', '', '')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO chunks (document_id, passage, text, splitting_version)"
                " SELECT id, 0, 'whole', 'whole-text' FROM documents"
            )
        )

    migrate(empty_database)

    with engine.connect() as connection:
        rows = connection.execute(text("SELECT text, section, embedding FROM chunks")).all()
        waits = connection.scalar(text("SELECT embedding_due_at <= now() FROM documents"))
    engine.dispose()
    assert rows == [("whole", None, None)]
    assert waits


def test_a_document_with_its_embeddings_does_not_wait_after_the_migration(
    empty_database: DatabaseSettings,
) -> None:
    migrate(empty_database, revision="0008")
    engine = create_engine(database_url(empty_database))
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO documents (source, instance, source_id, kind, title, access_label,"
                " updated_at, text, metadata, content_hash, chunks_hash) VALUES ('runbooks',"
                " 'samples', 'a.md', 'runbook', 'A', 'soc', now(), 'x', '{}', '', '')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO chunks (document_id, passage, text, embedding, embedding_model,"
                " splitting_version) SELECT id, 0, 'x', array_fill(1, ARRAY[1024])::vector, 'm',"
                " '1' FROM documents"
            )
        )

    migrate(empty_database)

    with engine.connect() as connection:
        state = connection.execute(
            text("SELECT embedding_due_at, embedding_tries, embedding_error FROM documents")
        ).one()
    engine.dispose()
    assert tuple(state) == (None, 0, None)


def test_the_command_explains_an_embedding_of_another_size(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    migrate(empty_database, revision="0006")
    engine = create_engine(database_url(empty_database))
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO documents (source, instance, source_id, kind, title, access_label,"
                " updated_at, text, metadata, content_hash, chunks_hash) VALUES ('runbooks',"
                " 'samples', 'a.md', 'runbook', 'A', 'soc', now(), 'whole', '{}', '', '')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO chunks (document_id, passage, text, embedding, embedding_model,"
                " splitting_version) SELECT id, 0, 'x', '[1,2]', 'm', '1' FROM documents"
            )
        )
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    assert "changed nothing" in caplog.text
    assert "embedding of another size" in caplog.text
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0006"
    engine.dispose()


def _catalog(settings: DatabaseSettings) -> list[tuple[object, ...]]:
    engine = create_engine(database_url(settings))
    with engine.connect() as connection:
        rows = [tuple(row) for row in connection.execute(CATALOG)]
    engine.dispose()
    return rows


def _run(settings: DatabaseSettings, statement: str) -> None:
    engine = create_engine(database_url(settings))
    with engine.begin() as connection:
        connection.execute(text(statement))
    engine.dispose()


def _only_error(caplog: pytest.LogCaptureFixture) -> str:
    """The text of the one error that was logged, which is one line without a traceback."""
    (record,) = [record for record in caplog.records if record.levelno >= logging.ERROR]
    message = record.getMessage()
    assert record.exc_info is None
    assert len(message.splitlines()) == 1
    return message


def test_the_command_explains_a_database_that_is_newer_than_the_code(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    migrate(empty_database)
    _run(empty_database, "UPDATE alembic_version SET version_num = 'from-newer-code'")
    before = _catalog(empty_database)
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    message = _only_error(caplog)
    assert "The database is newer than this code" in message
    assert "from-newer-code" in message
    assert _catalog(empty_database) == before


def test_an_unknown_target_is_not_reported_as_a_newer_database(
    empty_database: DatabaseSettings,
) -> None:
    with pytest.raises(CommandError, match="no-such-version"):
        migrate(empty_database, revision="no-such-version")


def test_the_command_explains_a_table_that_is_in_the_way(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    migrate(empty_database, revision="0003")
    _run(empty_database, "CREATE TABLE action_cases (made_by_hand text)")
    before = _catalog(empty_database)
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    message = _only_error(caplog)
    assert "The migration stopped and changed nothing" in message
    assert 'relation "action_cases" already exists' in message
    assert _catalog(empty_database) == before


def _database_with_a_waiting_document(settings: DatabaseSettings) -> None:
    """Migration 0009 updates this document, because its chunk has no embedding."""
    migrate(settings, revision="0008")
    _run(
        settings,
        "INSERT INTO documents (source, instance, source_id, kind, title, access_label,"
        " updated_at, text, metadata, content_hash, chunks_hash) VALUES ('runbooks',"
        " 'samples', 'a.md', 'runbook', 'A', 'soc', now(), 'private-text', '{}', '', '')",
    )
    _run(
        settings,
        "INSERT INTO chunks (document_id, passage, text, splitting_version)"
        " SELECT id, 0, 'private-text', '1' FROM documents",
    )


def test_the_command_names_the_rule_that_refuses_a_row_but_not_the_row(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _database_with_a_waiting_document(empty_database)
    _run(
        empty_database,
        "ALTER TABLE documents ADD CONSTRAINT made_by_hand CHECK (title <> 'A') NOT VALID",
    )
    before = _catalog(empty_database)
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    message = _only_error(caplog)
    assert "The migration stopped and changed nothing" in message
    assert 'violates check constraint "made_by_hand"' in message
    assert "private" not in caplog.text
    assert _catalog(empty_database) == before


@pytest.mark.parametrize(
    ("statement", "sqlstate"),
    [
        ("RAISE EXCEPTION 'refused %', OLD.text", "P0001"),
        ("RAISE integrity_constraint_violation USING MESSAGE = OLD.text", "23000"),
        ("RAISE data_exception USING MESSAGE = OLD.text", "22000"),
        ("RAISE lock_not_available USING MESSAGE = OLD.text", "55P03"),
        ("ASSERT false, 'refused ' || OLD.text", "P0004"),
        ("EXECUTE OLD.text", "42601"),
    ],
)
def test_the_command_hides_every_message_from_inside_a_database_function(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    statement: str,
    sqlstate: str,
) -> None:
    _database_with_a_waiting_document(empty_database)
    _run(
        empty_database,
        "CREATE FUNCTION made_by_hand() RETURNS trigger LANGUAGE plpgsql"
        f" AS $$ BEGIN {statement}; RETURN NEW; END $$;"
        " CREATE TRIGGER made_by_hand BEFORE UPDATE ON documents"
        " FOR EACH ROW EXECUTE FUNCTION made_by_hand()",
    )
    before = _catalog(empty_database)
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    message = _only_error(caplog)
    assert "only in the log of the database" in message
    assert f"SQLSTATE {sqlstate}" in message
    assert "embedding" not in message
    # Not the whole text: the server quotes only a part of a statement it cannot read.
    assert "private" not in caplog.text
    assert _catalog(empty_database) == before


def _use_one_migration(folder: Path, monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    """Replace all migrations by one that does only `step`."""
    (folder / "versions").mkdir()
    shutil.copy(migrate_module.MIGRATIONS_FOLDER / "env.py", folder)
    (folder / "versions" / "only.py").write_text(
        "from alembic import op\n"
        "revision = 'only'\n"
        "down_revision = None\n"
        "def upgrade() -> None:\n"
        f"    op.get_bind().exec_driver_sql({step})\n"
    )
    monkeypatch.setattr(migrate_module, "MIGRATIONS_FOLDER", folder)


def test_the_command_names_the_kind_of_error_for_a_busy_row(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    _run(empty_database, "CREATE TABLE numbers AS SELECT 1 AS number")
    _use_one_migration(tmp_path, monkeypatch, "'UPDATE numbers SET number = 2'")
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)
    monkeypatch.setattr(migrate_module, "LOCK_TIMEOUT_SECONDS", 1)
    other = create_engine(database_url(empty_database))
    with other.connect() as connection:
        connection.execute(text("SELECT FROM numbers FOR UPDATE"))
        assert main() == 1
        # A wait for a row looks like a function to the server, but there is none here.
        assert "trigger" not in _only_error(caplog)
        assert "LockNotAvailable (SQLSTATE 55P03)" in caplog.text
        assert connection.scalar(text("SELECT number FROM numbers")) == 1
    other.dispose()


@pytest.mark.parametrize(
    "step",
    [
        "'SELECT %s, %s', ('private',)",
        "'SELECT %s', ('private' + chr(0),)",
        "'SELECT ' + ', '.join(['%s'] * 70_000), ('private',) * 70_000",
    ],
    ids=["wrong number of parameters", "value the driver cannot send", "too many parameters"],
)
def test_a_mistake_in_our_code_keeps_its_traceback(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
    step: str,
) -> None:
    _use_one_migration(tmp_path, monkeypatch, step)
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    with pytest.raises(DBAPIError) as caught:
        main()

    shown = "".join(traceback.format_exception(caught.value)) + caplog.text
    assert "The migration stopped" not in shown
    assert empty_database.password.get_secret_value() not in shown


def test_only_an_embedding_gets_the_text_about_embeddings(
    empty_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    _use_one_migration(tmp_path, monkeypatch, "'SELECT 1 / 0'")
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    message = _only_error(caplog)
    assert "The database refused a step" in message
    assert "SQLSTATE 22012" in message
    assert "embedding" not in message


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
