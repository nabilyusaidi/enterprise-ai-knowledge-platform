"""Saves a page of items together with the position of its connector, in one transaction.

A connector may find changes by comparing the source with its position. A page that is stored in
part, and then fails, could leave items that no later read corrects.

Embeddings can take minutes, so all of them are made before the transaction opens.
"""

import asyncio
import logging
import unicodedata
from array import array
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from collections.abc import Set as AbstractSet
from contextlib import asynccontextmanager
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import MappedPage, ReadStoppedError, StoredPage
from knowledge_platform.core import (
    Document,
    MappingError,
    PositionMovedError,
    Record,
    SourceRef,
)
from knowledge_platform.embedding import (
    Embedder,
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
)
from knowledge_platform.ingestion.splitting import (
    SPLITTING_VERSION,
    Passage,
    clean_title,
    split_text,
)
from knowledge_platform.storage import (
    EMBEDDING_SIZE,
    Chunk,
    ChunkedDocument,
    DatabaseCheckpointStore,
    StoredState,
    compare_documents,
    delete_documents,
    delete_missing_documents,
    delete_missing_records,
    delete_records,
    store_documents,
    store_records,
    update_details,
)

# About 650,000 characters, a book of 300 pages. A small text with very many headings could
# otherwise keep the embedding server busy for hours.
MAX_CHUNKS_PER_DOCUMENT = 500
# For one statement, which may take 10 seconds. The largest document fits.
CHUNKS_PER_GROUP = 500
# For one request. Together with one fetch it must stay below the time a job is claimed for.
CALL_LIMIT_SECONDS = 120
# Cleaning goes through every character, and a title has no limit of its own.
LONGEST_TITLE_READ = 4000
# Stored with every chunk. The second part changes when `_text_to_embed` does.
CHUNK_VERSION = f"{SPLITTING_VERSION}/title-1"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _CutDocument:
    document: Document
    # The title in the form that is embedded.
    title: str
    passages: tuple[Passage, ...]


@dataclass(frozen=True)
class _EmbeddedDocument:
    cut: _CutDocument
    # One for each passage. A tuple of floats takes eight times as much memory.
    embeddings: list[array[float]]


class DatabasePageStore:
    """A PageStore that saves each page in one transaction of its own.

    `keep_claim` runs last in every transaction, and after every call to the embedder. When it
    raises, nothing of that page is kept. `should_stop` is asked before every call to the
    embedder.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        embedder: Embedder,
        *,
        keep_claim: Callable[[AsyncConnection], Awaitable[None]] | None = None,
        should_stop: Callable[[], bool] = lambda: False,
    ) -> None:
        self._engine = engine
        self._embedder = embedder
        self._keep_claim = keep_claim
        self._should_stop = should_stop

    async def load_position(self, source: str, instance: str) -> str | None:
        async with self._engine.connect() as connection:
            return await DatabaseCheckpointStore(connection).load(source, instance)

    async def store_page(self, page: MappedPage) -> StoredPage:
        """Store the page and its position.

        A document that is too long is refused, and its older version is deleted. Any other
        failure of the embedder is passed on, and nothing is stored.
        """
        if page.item_type is Document:
            return await self._store_documents(page)
        async with self._transaction() as connection:
            await _move_position(connection, page)
            changed = await store_records(connection, page.items)
            changed += await delete_records(connection, page.deleted)
        return StoredPage(changed=changed)

    async def remove_missing(
        self,
        source: str,
        instance: str,
        item_type: type[Record] | type[Document],
        kept: AbstractSet[str],
        *,
        expected: str | None,
    ) -> int:
        delete_missing = (
            delete_missing_records if item_type is Record else delete_missing_documents
        )
        async with self._transaction() as connection:
            # First, so an item that another reader stored since is not taken for a missing one.
            await DatabaseCheckpointStore(connection).check(source, instance, expected=expected)
            return await delete_missing(connection, source, instance, kept)

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncConnection]:
        async with self._engine.begin() as connection:
            yield connection
            await self._check_claim(connection)

    async def _store_documents(self, page: MappedPage) -> StoredPage:
        latest = list({document.ref: document for document in page.items}.values())
        # Outside the event loop, because a text of some megabytes takes seconds.
        cut, refused = await asyncio.to_thread(_cut_documents, latest)
        async with self._engine.connect() as connection:
            before = await self._compare(connection, latest)
        fitting = {ref for ref, state in before.items() if state.same_chunks}
        kept = [item.document for item in cut if item.document.ref in fitting]
        embedded, too_long = await self._embed_documents(
            item for item in cut if item.document.ref not in fitting
        )
        refused += too_long

        async with self._transaction() as connection:
            # First, so two readers of one source wait here and not halfway through each other.
            await _move_position(connection, page)
            # The position does not show a reader that stored something without moving it.
            if await self._compare(connection, latest) != before:
                raise PositionMovedError("another reader changed the documents of this page")
            # The older version of a refused document has the older access label, so nobody may
            # find it any more.
            gone = [*page.deleted, *(error.ref for error in refused)]
            changed = await delete_documents(connection, gone)
            changed += await update_details(connection, kept)
            for group in _groups(embedded):
                ready = await asyncio.to_thread(self._with_chunks, group)
                changed += await store_documents(connection, ready)
        for error in refused:
            if error.ref in before:
                logger.warning(
                    "The older version was removed, because the new one is refused: %s", error
                )
        return StoredPage(changed=changed, refused=tuple(refused))

    async def _embed_documents(
        self, items: Iterable[_CutDocument]
    ) -> tuple[list[_EmbeddedDocument], list[MappingError]]:
        """Return the documents with their embeddings, and an error for each one too long."""
        embedded: list[_EmbeddedDocument] = []
        refused: list[MappingError] = []
        # One document at a time: the server refuses a whole call without naming the text.
        for item in items:
            try:
                embedded.append(_EmbeddedDocument(item, await self._embed_passages(item)))
            except TextTooLongError:
                problem = "a chunk is too long for the embedding model"
                refused.append(MappingError(item.document.ref, problem))
                # A refused call takes time too.
                await self._renew_claim()
        return embedded, refused

    async def _embed_passages(self, item: _CutDocument) -> list[array[float]]:
        if self._embedder.dimensions != EMBEDDING_SIZE:
            raise EmbeddingError(
                f"the embedding model gives {self._embedder.dimensions} numbers,"
                f" and the database keeps {EMBEDDING_SIZE}"
            )
        embeddings: list[array[float]] = []
        for start in range(0, len(item.passages), self._embedder.batch_size):
            if self._should_stop():
                raise ReadStoppedError
            passages = item.passages[start : start + self._embedder.batch_size]
            found = await self._embed([_text_to_embed(item.title, part) for part in passages])
            embeddings += (array("f", embedding) for embedding in found)
            await self._renew_claim()
        return embeddings

    def _with_chunks(self, group: Iterable[_EmbeddedDocument]) -> list[ChunkedDocument]:
        return [
            ChunkedDocument(
                document=item.cut.document,
                chunks=tuple(
                    Chunk(
                        passage=passage.number,
                        section=passage.section,
                        text=passage.text,
                        embedding=tuple(embedding),
                        embedding_model=self._embedder.model_version,
                        splitting_version=CHUNK_VERSION,
                    )
                    for passage, embedding in zip(item.cut.passages, item.embeddings, strict=True)
                ),
            )
            for item in group
        ]

    async def _embed(self, texts: list[str]) -> tuple[tuple[float, ...], ...]:
        limit = asyncio.timeout(CALL_LIMIT_SECONDS)
        try:
            async with limit:
                return await self._embedder.embed_documents(texts)
        except TimeoutError:
            if not limit.expired():
                raise
        raise TemporaryEmbeddingError("the embedder took too long to answer")

    async def _compare(
        self, connection: AsyncConnection, items: Iterable[Document]
    ) -> dict[SourceRef, StoredState]:
        return await compare_documents(
            connection,
            items,
            embedding_model=self._embedder.model_version,
            splitting_version=CHUNK_VERSION,
        )

    async def _renew_claim(self) -> None:
        if self._keep_claim is not None:
            async with self._engine.begin() as connection:
                await self._keep_claim(connection)

    async def _check_claim(self, connection: AsyncConnection) -> None:
        if self._keep_claim is not None:
            await self._keep_claim(connection)


async def _move_position(connection: AsyncConnection, page: MappedPage) -> None:
    positions = DatabaseCheckpointStore(connection)
    if page.cursor is None or page.cursor == page.expected:
        await positions.check(page.source, page.instance, expected=page.expected)
    else:
        await positions.save(page.source, page.instance, page.cursor, expected=page.expected)


def _cut_documents(
    items: Iterable[Document],
) -> tuple[list[_CutDocument], list[MappingError]]:
    """Split every document. A document with too many chunks gives an error."""
    cut: list[_CutDocument] = []
    refused: list[MappingError] = []
    for document in items:
        passages = split_text(document.text, limit=MAX_CHUNKS_PER_DOCUMENT + 1)
        if len(passages) > MAX_CHUNKS_PER_DOCUMENT:
            problem = f"has more than {MAX_CHUNKS_PER_DOCUMENT} chunks"
            refused.append(MappingError(document.ref, problem))
        else:
            title = _without_hidden_text(clean_title(document.title[:LONGEST_TITLE_READ]))
            cut.append(_CutDocument(document, title, passages))
    return cut, refused


def _groups(items: Iterable[_EmbeddedDocument]) -> Iterator[list[_EmbeddedDocument]]:
    """Put whole documents together, up to CHUNKS_PER_GROUP chunks at a time."""
    group: list[_EmbeddedDocument] = []
    size = 0
    for item in items:
        if group and size + len(item.embeddings) > CHUNKS_PER_GROUP:
            yield group
            group, size = [], 0
        group.append(item)
        size += len(item.embeddings)
    if group:
        yield group


def _text_to_embed(title: str, passage: Passage) -> str:
    """The passage with its place in front, because a passage often leaves out its subject."""
    section = _without_hidden_text(passage.section or "")
    if not section:
        place = title
    elif not title or section == title or section.startswith(f"{title} > "):
        place = section
    else:
        place = f"{title} > {section}"
    return f"{place}\n\n{passage.text}" if place else passage.text


def _without_hidden_text(name: str) -> str:
    """Leave out variation selectors and tag characters, which can hide a text in a title."""
    return "".join(filter(_is_shown, name)).strip()


def _is_shown(character: str) -> bool:
    is_tag = "\U000e0000" <= character <= "\U000e007f"
    return not is_tag and "VARIATION SELECTOR" not in unicodedata.name(character, "")
