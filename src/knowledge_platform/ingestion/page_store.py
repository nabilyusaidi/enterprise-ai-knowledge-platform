"""Saves a page of items together with the position of its connector, in one transaction.

A connector may find changes by comparing the source with its position. A page that is stored in
part, and then fails, could leave items that no later read corrects.

Embeddings can take minutes and need a server that can be down, so documents are stored without
them. They are added afterwards, see missing_embeddings.py.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from collections.abc import Set as AbstractSet
from contextlib import asynccontextmanager
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import MappedPage, StoredPage
from knowledge_platform.core import Document, MappingError, Record
from knowledge_platform.ingestion.embedding_text import CHUNK_VERSION
from knowledge_platform.ingestion.splitting import Passage, split_text
from knowledge_platform.storage import (
    Chunk,
    ChunkedDocument,
    DatabaseCheckpointStore,
    compare_documents,
    delete_documents,
    delete_missing_documents,
    delete_missing_records,
    delete_records,
    lock_documents,
    remove_embeddings,
    retry_failed_embeddings,
    store_documents,
    store_records,
    update_details,
)

# About 650,000 characters, a book of 300 pages. A small text with very many headings could
# otherwise keep the embedding server busy for hours.
MAX_CHUNKS_PER_DOCUMENT = 500
# For one statement, which may take 10 seconds. The largest document fits.
CHUNKS_PER_GROUP = 500
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _CutDocument:
    document: Document
    passages: tuple[Passage, ...]


class DatabasePageStore:
    """A PageStore that saves each page in one transaction of its own.

    `embedding_model` is the version of the current model: embeddings of another one are removed.
    `keep_claim` runs last in every transaction. When it raises, nothing of that page is kept.
    With `retry_failed_embeddings`, documents whose embeddings failed for good wait for them again.
    Use that only when a person asked for a read, or a source that always gives everything would
    have them tried without end.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        embedding_model: str,
        keep_claim: Callable[[AsyncConnection], Awaitable[None]] | None = None,
        retry_failed_embeddings: bool = False,
    ) -> None:
        self._engine = engine
        self._embedding_model = embedding_model
        self._keep_claim = keep_claim
        self._retry_failed_embeddings = retry_failed_embeddings

    async def load_position(self, source: str, instance: str) -> str | None:
        async with self._engine.connect() as connection:
            return await DatabaseCheckpointStore(connection).load(source, instance)

    async def store_page(self, page: MappedPage) -> StoredPage:
        """Store the page and its position.

        A document with too many chunks is refused, and its older version is deleted.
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
        latest = {document.ref: document for document in page.items}
        # Outside the event loop, because a text of some megabytes takes seconds.
        cut, refused = await asyncio.to_thread(_cut_documents, latest.values())
        async with self._transaction() as connection:
            # First, so two readers of one source wait here and not halfway through each other.
            await _move_position(connection, page)
            await lock_documents(connection, (*latest, *page.deleted))
            before = await compare_documents(
                connection,
                latest.values(),
                embedding_model=self._embedding_model,
                splitting_version=CHUNK_VERSION,
            )
            same = [
                item
                for item in cut
                if item.document.ref in before and before[item.document.ref].same_chunks
            ]
            other_model = [item for item in same if before[item.document.ref].other_model]
            same_refs = {item.document.ref for item in same}
            # The older version of a refused document has the older access label, so nobody may
            # find it any more.
            gone = [*page.deleted, *(error.ref for error in refused)]
            changed = await delete_documents(connection, gone)
            changed_refs = await update_details(connection, [item.document for item in same])
            for group in _groups(other_model):
                refs = [item.document.ref for item in group]
                changed_refs |= await remove_embeddings(connection, refs)
            changed += len(changed_refs)
            if self._retry_failed_embeddings:
                await retry_failed_embeddings(connection, same_refs)
            for group in _groups(item for item in cut if item.document.ref not in same_refs):
                changed += await store_documents(connection, map(_with_chunks, group))
        for error in refused:
            if error.ref in before:
                logger.warning(
                    "The older version was removed, because the new one is refused: %s", error
                )
        return StoredPage(changed=changed, refused=tuple(refused))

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
            cut.append(_CutDocument(document, passages))
    return cut, refused


def _groups(items: Iterable[_CutDocument]) -> Iterator[list[_CutDocument]]:
    """Put whole documents together, up to CHUNKS_PER_GROUP chunks at a time."""
    group: list[_CutDocument] = []
    size = 0
    for item in items:
        if group and size + len(item.passages) > CHUNKS_PER_GROUP:
            yield group
            group, size = [], 0
        group.append(item)
        size += len(item.passages)
    if group:
        yield group


def _with_chunks(item: _CutDocument) -> ChunkedDocument:
    return ChunkedDocument(
        document=item.document,
        chunks=tuple(
            Chunk(
                passage=passage.number,
                section=passage.section,
                text=passage.text,
                splitting_version=CHUNK_VERSION,
            )
            for passage in item.passages
        ),
    )
