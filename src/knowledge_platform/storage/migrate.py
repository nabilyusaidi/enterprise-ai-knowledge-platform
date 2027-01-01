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
from sqlalchemy.exc import DataError, DBAPIError, OperationalError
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

# Where the server says a message comes from when a RAISE statement in a function wrote it.
_RAISE_STATEMENT = "exec_stmt_raise"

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


def _reason(error: DBAPIError) -> str:
    """The server's message without row values (see `hide_row_values`), on one line."""
    # Such a message is free text, so it can hold stored values.
    if isinstance(error.orig, psycopg.Error) and (
        error.orig.diag.source_function == _RAISE_STATEMENT
    ):
        return (
            "a trigger or function in the database stopped it. Its message is only in the log of"
            f" the database (SQLSTATE {error.orig.sqlstate})"
        )
    return " ".join(str(error.orig).split())


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        migrate(load_database_settings(os.environ, DatabaseAccount.OWNER))
    except (DatabaseSettingsError, DatabaseNewerThanCodeError) as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all, a traceback adds nothing
        return 1
    except OperationalError as error:
        logger.error("The migration stopped: %s", _reason(error))  # noqa: TRY400
        return 1
    except DataError as error:
        logger.error(  # noqa: TRY400
            "The migration stopped and changed nothing. A stored value does not fit the new type"
            " of its column, for example an embedding of another size: %s",
            _reason(error),
        )
        return 1
    except DBAPIError as error:
        logger.error(  # noqa: TRY400
            "The migration stopped and changed nothing. The database refused a step: %s."
            " What to do is in docs/setup/database.md.",
            _reason(error),
        )
        return 1
    logger.info("The database is up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
