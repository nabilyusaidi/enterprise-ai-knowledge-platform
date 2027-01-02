"""Brings the database to the newest version: python -m knowledge_platform.storage.migrate"""

import logging
import os
import sys
from pathlib import Path

import psycopg
from alembic import command
from alembic.config import Config
from alembic.script.revision import ResolutionError
from alembic.util import CommandError
from sqlalchemy import create_engine
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.pool import NullPool

from knowledge_platform.storage.database import connection_arguments, database_url, hide_row_values
from knowledge_platform.storage.settings import (
    DatabaseAccount,
    DatabaseSettings,
    DatabaseSettingsError,
    load_database_settings,
)

MIGRATIONS_FOLDER = Path(__file__).parent / "migrations"
# Building an index on a large table takes longer than any search may.
STATEMENT_TIMEOUT_SECONDS = 900
# A migration that waits for a busy table makes every later query on that table wait too.
LOCK_TIMEOUT_SECONDS = 10

# The part of pgvector that refuses an embedding of another size.
_EMBEDDING_SIZE_CHECK = "CheckExpectedDim"

logger = logging.getLogger(__name__)


class DatabaseNewerThanCodeError(Exception):
    """The database has a version that this code has no migration for."""

    def __init__(self, version: str) -> None:
        super().__init__(
            f"The database is newer than this code, which does not know its version {version!r}."
            " Nothing was changed. Use the newer code again, or restore a backup from before the"
            " update."
        )


def migrate(settings: DatabaseSettings, *, revision: str = "head") -> None:
    """Run the missing migrations up to `revision`, in one transaction. Needs the owner account.

    Raises `DatabaseNewerThanCodeError` when the database has a version this code does not know.
    """
    engine = create_engine(
        database_url(settings),
        poolclass=NullPool,
        hide_parameters=True,
        connect_args=connection_arguments(
            settings, statement_timeout_seconds=STATEMENT_TIMEOUT_SECONDS
        ),
    )
    hide_row_values(engine)
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_FOLDER).replace("%", "%%"))
    config.set_main_option("path_separator", "os")
    with engine.connect() as connection:
        config.attributes["connection"] = connection
        config.attributes["lock_timeout"] = f"{LOCK_TIMEOUT_SECONDS}s"
        try:
            command.upgrade(config, revision)
        except CommandError as error:
            unknown = error.__cause__
            # The unknown version can also be the one that the caller asked for.
            if isinstance(unknown, ResolutionError) and unknown.argument != revision:
                raise DatabaseNewerThanCodeError(unknown.argument) from error
            raise


def _explanation(error: DBAPIError) -> str | None:
    """Say on one line why the database refused, or None when the database did not refuse."""
    cause = error.orig
    if not isinstance(cause, psycopg.Error):
        return None
    if cause.sqlstate is None:
        # The driver found the problem. Without a connection that is no mistake in the code.
        has_no_connection = error.statement is None or error.connection_invalidated
        is_outage = isinstance(error, OperationalError) and has_no_connection
        return _stopped(cause) if is_outage else None
    # Errors from inside a trigger or function always have a context, and their message can hold
    # stored values. Some others have one too, such as a wait for a busy row.
    if cause.diag.context is not None:
        return (
            "The migration stopped and changed nothing. The database refused a step:"
            f" {type(cause).__name__} (SQLSTATE {cause.sqlstate}). The full message can hold"
            " stored data, so it is only in the log of the database."
            " What to do is in docs/setup/database.md."
        )
    if isinstance(error, OperationalError):
        return _stopped(cause)
    if cause.diag.source_function == _EMBEDDING_SIZE_CHECK:
        return (
            "The migration stopped and changed nothing. A stored value does not fit the new type"
            f" of its column, because it is an embedding of another size: {_one_line(cause)}"
        )
    if isinstance(cause, psycopg.errors.DependentObjectsStillExist):
        # This detail holds only names, such as the view that uses the table, and no stored data.
        return (
            "The migration stopped and changed nothing. Something else uses what this update"
            f" deletes: {' '.join((cause.diag.message_detail or _one_line(cause)).split())}."
            " What to do is in docs/setup/database.md."
        )
    return (
        "The migration stopped and changed nothing. The database refused a step:"
        f" {_one_line(cause)}. What to do is in docs/setup/database.md."
    )


def _stopped(cause: psycopg.Error) -> str:
    return f"The migration stopped: {_one_line(cause)}"


def _one_line(cause: psycopg.Error) -> str:
    return " ".join(str(cause).split())


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        migrate(load_database_settings(os.environ, DatabaseAccount.OWNER))
    except (DatabaseSettingsError, DatabaseNewerThanCodeError) as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all, a traceback adds nothing
        return 1
    except DBAPIError as error:
        explanation = _explanation(error)
        if explanation is None:
            raise
        logger.error("%s", explanation)  # noqa: TRY400 - a traceback would add nothing
        return 1
    logger.info("The database is up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
