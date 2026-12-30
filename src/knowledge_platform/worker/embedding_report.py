"""Reports missing embeddings: python -m knowledge_platform.worker.embedding_report"""

import asyncio
import logging
import os
import sys

from sqlalchemy.exc import SQLAlchemyError

from knowledge_platform.ingestion import describe_ref
from knowledge_platform.storage import (
    DatabaseAccount,
    DatabaseSettings,
    DatabaseSettingsError,
    FailedDocument,
    MissingCounts,
    count_missing_embeddings,
    create_database_engine,
    describe_database_error,
    list_failed_documents,
    load_database_settings,
)

MAX_LISTED = 20

logger = logging.getLogger(__name__)


async def look_up(database: DatabaseSettings) -> tuple[MissingCounts, tuple[FailedDocument, ...]]:
    """Return the counts, and one failed document more than is listed when there are more."""
    engine = create_database_engine(database)
    try:
        async with engine.connect() as connection:
            return (
                await count_missing_embeddings(connection),
                await list_failed_documents(connection, limit=MAX_LISTED + 1),
            )
    finally:
        await engine.dispose()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        database = load_database_settings(os.environ, DatabaseAccount.APP)
        counts, failed = asyncio.run(look_up(database))
    except DatabaseSettingsError as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all
        return 1
    except SQLAlchemyError as error:
        logger.error("Nothing was counted: %s", describe_database_error(error))  # noqa: TRY400
        return 1
    logger.info("Chunks that wait for an embedding: %s", counts.waiting)
    logger.info("Chunks whose embedding failed for good: %s", counts.failed)
    for item in failed[:MAX_LISTED]:
        logger.info("Failed: %s %s", describe_ref(item.ref), item.error)
    if len(failed) > MAX_LISTED:
        logger.info("Only the first %s documents are listed", MAX_LISTED)
    return 0


if __name__ == "__main__":
    sys.exit(main())
