"""Makes the embeddings that stored documents still miss, one document at a time."""

import asyncio
import logging
import time
from collections.abc import Callable
from datetime import timedelta
from itertools import batched

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.core import SourceRef
from knowledge_platform.embedding import (
    Embedder,
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
)
from knowledge_platform.ingestion.embedding_text import (
    text_to_embed,
    texts_for_check,
    title_to_embed,
)
from knowledge_platform.storage import (
    EMBEDDING_SIZE,
    WaitingChunk,
    WaitingDocument,
    claim_waiting_document,
    describe_database_error,
    is_database_outage,
    note_embedding_failure,
    release_waiting_document,
    save_embeddings,
)

# Longer than a check of the server and one more call may take together, see MAX_TIMEOUT_SECONDS.
# Every saved batch starts it again.
CLAIM_TIME = timedelta(minutes=5)
# The embedder ends a call after its own time limit. This is for one that does not.
EXTRA_SECONDS = 10
MAX_TRIES = 3
RETRY_WAIT = timedelta(minutes=1)
SERVER_WAIT_SECONDS = 60.0
MAX_MESSAGE_LENGTH = 300
_LONGEST_ID_SHOWN = 200

logger = logging.getLogger(__name__)


class EmbeddingMaker:
    """Adds missing embeddings to stored documents.

    A failure can be the fault of the server or of one document. So after every failure, and at
    the start, the server first has to embed a full batch of large texts: a server without enough
    memory can still answer a short one. While it does not, no document is tried and no try is used
    up. A document can still lose one try when an outage begins.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        embedder: Embedder,
        *,
        clock: Callable[[], float] = time.time,
        should_stop: Callable[[], bool] = lambda: False,
    ) -> None:
        self._engine = engine
        self._embedder = embedder
        self._clock = clock
        self._should_stop = should_stop
        self._server_works = False
        self._next_check = 0.0
        # Of this outage, so that each kind of error is logged once.
        self._logged_errors: set[str] = set()
        self._completed = 0

    async def embed_next_document(self) -> bool:
        """Make the missing embeddings of one document, or note why that failed.

        Returns False when the next call should wait: no document is due, the server does not
        work, or the worker is stopping.
        Embeddings are saved after each call to the server, so a stop loses one call at most.
        """
        if not self._server_works and self._clock() < self._next_check:
            return False
        async with self._engine.begin() as connection:
            document = await claim_waiting_document(connection, claim_time=CLAIM_TIME)
        if document is None:
            if self._completed:
                logger.info("Embeddings were added to %s documents", self._completed)
            self._completed = 0
            return False
        if not self._server_works and not await self._check_server():
            await self._release(document)
            return False
        return await self._embed_document(document)

    async def _check_server(self) -> bool:
        try:
            if self._embedder.dimensions != EMBEDDING_SIZE:
                raise EmbeddingError(  # noqa: TRY301
                    f"the embedding model gives {self._embedder.dimensions} numbers,"
                    f" and the database keeps {EMBEDDING_SIZE}"
                )
            await self._call(texts_for_check(self._embedder.batch_size))
        except Exception as error:  # noqa: BLE001
            # Any fault here also stops every document, and the next check may work.
            self._next_check = self._clock() + SERVER_WAIT_SECONDS
            if type(error).__name__ not in self._logged_errors:
                self._logged_errors.add(type(error).__name__)
                logger.warning(
                    "No embeddings can be made, so documents wait for them. It is tried again"
                    " every %.0f seconds. If only large requests fail, lower"
                    " EMBEDDINGS_BATCH_SIZE. %s",
                    SERVER_WAIT_SECONDS,
                    _describe(error),
                )
            return False
        if self._logged_errors:
            logger.info("The embedding server works again")
        self._logged_errors.clear()
        self._server_works = True
        return True

    async def _embed_document(self, document: WaitingDocument) -> bool:
        title = title_to_embed(document.title)
        # One empty batch when nothing is missing, so the document still stops waiting.
        batches = list(batched(document.chunks, self._embedder.batch_size, strict=False)) or [()]
        for batch in batches:
            if self._should_stop():
                await self._release(document)
                return False
            failure: Exception | None = None
            try:
                embeddings = await self._embed(title, batch)
            except Exception as error:  # noqa: BLE001
                # One document must not end the work on all others, whatever goes wrong with it.
                failure = error
            # Out here, or an error while noting it would carry the first one, and its values.
            if failure is not None:
                is_too_long = isinstance(failure, TextTooLongError)
                self._server_works = is_too_long
                await self._note_failure(document, failure, is_final=is_too_long)
                return True
            try:
                is_saved = await self._save(document, embeddings)
            except Exception as error:
                if is_database_outage(error):
                    raise
                failure = error
            if failure is not None:
                await self._note_failure(document, failure)
                return True
            if not is_saved:
                # The new version, if there is one, waits for embeddings of its own.
                logger.debug(
                    "Changed while its embeddings were made: %s", describe_ref(document.ref)
                )
                return True
        self._completed += 1
        return True

    async def _embed(
        self, title: str, batch: tuple[WaitingChunk, ...]
    ) -> list[tuple[int, tuple[float, ...]]]:
        if not batch:
            return []
        embeddings = await self._call(
            [text_to_embed(title, chunk.section, chunk.text) for chunk in batch]
        )
        return [
            (chunk.passage, embedding) for chunk, embedding in zip(batch, embeddings, strict=True)
        ]

    async def _call(self, texts: list[str]) -> tuple[tuple[float, ...], ...]:
        limit = asyncio.timeout(self._embedder.timeout_seconds + EXTRA_SECONDS)
        try:
            async with limit:
                return await self._embedder.embed_documents(texts)
        except TimeoutError:
            if not limit.expired():
                raise
        raise TemporaryEmbeddingError("the embedder took too long to answer")

    async def _save(
        self, document: WaitingDocument, embeddings: list[tuple[int, tuple[float, ...]]]
    ) -> bool:
        async with self._engine.begin() as connection:
            return await save_embeddings(
                connection,
                document,
                embeddings,
                embedding_model=self._embedder.model_version,
                claim_time=CLAIM_TIME,
            )

    async def _release(self, document: WaitingDocument) -> None:
        async with self._engine.begin() as connection:
            await release_waiting_document(connection, document)

    async def _note_failure(
        self, document: WaitingDocument, error: Exception, *, is_final: bool = False
    ) -> None:
        is_final = is_final or document.tries + 1 >= MAX_TRIES
        async with self._engine.begin() as connection:
            is_noted = await note_embedding_failure(
                connection,
                document,
                error=type(error).__name__
                if isinstance(error, EmbeddingError | SQLAlchemyError)
                else "UnexpectedError",
                retry_after=None if is_final else RETRY_WAIT,
            )
        if not is_noted:
            return
        if is_final:
            logger.error(
                "The embeddings of %s failed for good. They are tried again when its title or"
                " text changes, or when its source is read from the start. %s",
                describe_ref(document.ref),
                _describe(error),
            )
        else:
            logger.info(
                "The embeddings of %s failed, try %s of %s. %s",
                describe_ref(document.ref),
                document.tries + 1,
                MAX_TRIES,
                _describe(error),
            )


def _describe(error: Exception) -> str:
    """Say what went wrong. Only the messages of the embedder are safe to show."""
    if isinstance(error, SQLAlchemyError):
        return describe_database_error(error)
    if isinstance(error, EmbeddingError):
        return f"{type(error).__name__}: {str(error)[:MAX_MESSAGE_LENGTH]!r}"
    return type(error).__name__


def describe_ref(ref: SourceRef) -> str:
    """Name an item in one line, for a log."""
    # Quoted, because a line break in an id could fake a log line.
    return f"{ref.source!r} {ref.instance!r} {ref.source_id[:_LONGEST_ID_SHOWN]!r}"
