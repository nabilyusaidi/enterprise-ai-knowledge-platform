"""Starts the worker: python -m knowledge_platform.worker"""

import asyncio
import logging
import os
import signal
import sys

from knowledge_platform.embedding import (
    EmbeddingClient,
    EmbeddingSettings,
    EmbeddingSettingsError,
    load_embedding_settings,
)
from knowledge_platform.storage import (
    DatabaseAccount,
    DatabaseSettings,
    DatabaseSettingsError,
    create_database_engine,
    load_database_settings,
)
from knowledge_platform.worker.settings import (
    WorkerSettings,
    WorkerSettingsError,
    load_worker_settings,
)
from knowledge_platform.worker.sources import ReadableSource, load_sources
from knowledge_platform.worker.worker import Worker

logger = logging.getLogger(__name__)


async def run(
    database: DatabaseSettings,
    embeddings: EmbeddingSettings,
    sources: tuple[ReadableSource, ...],
    settings: WorkerSettings,
) -> None:
    engine = create_database_engine(database)
    try:
        # It connects at the first text, so the worker starts without the embedding server.
        async with EmbeddingClient(embeddings) as embedder:
            worker = Worker(
                engine,
                sources,
                embedder,
                concurrency=settings.concurrency,
                keep_finished_days=settings.keep_finished_days,
                keep_failed_days=settings.keep_failed_days,
            )
            loop = asyncio.get_running_loop()
            for signal_number in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(signal_number, worker.stop)
            logger.info("The worker started with %s sources", len(sources))
            await worker.run()
            logger.info("The worker stopped")
    finally:
        await engine.dispose()


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        settings = load_worker_settings(os.environ)
        sources = load_sources(os.environ)
        database = load_database_settings(os.environ, DatabaseAccount.APP)
        embeddings = load_embedding_settings(os.environ)
        # Every reader and the loop that adds jobs may each need a connection. Removing old
        # jobs and saving embeddings are short, so they may wait for one.
        if database.pool_size <= settings.concurrency:
            raise WorkerSettingsError("WORKER_CONCURRENCY must be less than DATABASE_POOL_SIZE")
    except (DatabaseSettingsError, EmbeddingSettingsError, WorkerSettingsError) as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all
        return 1
    asyncio.run(run(database, embeddings, sources, settings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
