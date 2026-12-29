"""Brings the database to the newest version: python -m knowledge_platform.storage.migrate"""

import logging
import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.exc import DataError, OperationalError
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

logger = logging.getLogger(__name__)


def migrate(settings: DatabaseSettings, *, revision: str = "head") -> None:
    """Run the missing migrations up to `revision`, in one transaction. Needs the owner account."""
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
        command.upgrade(config, revision)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        migrate(load_database_settings(os.environ, DatabaseAccount.OWNER))
    except DatabaseSettingsError as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all, a traceback adds nothing
        return 1
    except OperationalError as error:
        logger.error("The migration stopped: %s", error.orig)  # noqa: TRY400
        return 1
    except DataError as error:
        logger.error(  # noqa: TRY400
            "The migration stopped and changed nothing. A stored value does not fit the new type"
            " of its column, for example an embedding of another size: %s",
            error.orig,
        )
        return 1
    logger.info("The database is up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
