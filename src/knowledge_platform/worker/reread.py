"""Reads one source again from the start: python -m knowledge_platform.worker.reread --help"""

import argparse
import asyncio
import logging
import os
import sys
import time

from sqlalchemy.exc import SQLAlchemyError

from knowledge_platform.storage import (
    DatabaseAccount,
    DatabaseSettings,
    DatabaseSettingsError,
    create_database_engine,
    describe_database_error,
    load_database_settings,
)
from knowledge_platform.worker.jobs import JobKind, ReadPayload, add_read_job
from knowledge_platform.worker.settings import WorkerSettingsError
from knowledge_platform.worker.sources import load_sources

logger = logging.getLogger(__name__)


async def ask_for_reread(database: DatabaseSettings, payload: ReadPayload) -> bool:
    """Add the job. Returns False when one is already waiting or running."""
    engine = create_database_engine(database)
    try:
        async with engine.begin() as connection:
            return await add_read_job(connection, JobKind.REREAD, payload, moment=int(time.time()))
    finally:
        await engine.dispose()


def _arguments(given: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m knowledge_platform.worker.reread",
        description="Ask the worker to read one source again from the start.",
    )
    parser.add_argument("source", help="for example runbooks")
    parser.add_argument("instance", help="the instance name from the pack's settings")
    parser.add_argument(
        "--remove-missing",
        action="store_true",
        help="also delete stored items that the source no longer has. Do not use it for a source"
        " that drops old items itself, such as alerts that are kept for 90 days",
    )
    return parser.parse_args(given)


def main(given: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    arguments = _arguments(given)
    wanted = (arguments.source, arguments.instance)
    try:
        known = [readable.key for readable in load_sources(os.environ)]
        database = load_database_settings(os.environ, DatabaseAccount.APP)
    except (DatabaseSettingsError, WorkerSettingsError) as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all
        return 1
    if wanted not in known:
        choices = ", ".join(f"{source} {instance}" for source, instance in known)
        logger.error("There is no such source. Choose one of: %s", choices)
        return 1
    payload = ReadPayload(
        source=arguments.source,
        instance=arguments.instance,
        remove_missing=arguments.remove_missing,
    )
    try:
        added = asyncio.run(ask_for_reread(database, payload))
    except SQLAlchemyError as error:
        logger.error("The job was not added: %s", describe_database_error(error))  # noqa: TRY400
        return 1
    if not added:
        logger.error("A reread of this source is already waiting or running")
        return 1
    logger.info("The worker will read %s %s from the start", *wanted)
    return 0


if __name__ == "__main__":
    sys.exit(main())
