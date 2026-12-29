"""Saves a page of items together with the position of its connector."""

from collections.abc import Awaitable, Callable
from collections.abc import Set as AbstractSet

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import MappedPage
from knowledge_platform.core import Document, Record
from knowledge_platform.storage import (
    Chunk,
    ChunkedDocument,
    DatabaseCheckpointStore,
    delete_documents,
    delete_missing_documents,
    delete_missing_records,
    delete_records,
    store_documents,
    store_records,
)

_WHOLE_TEXT = "whole-text"


class DatabasePageStore:
    """A PageStore that saves each page in one transaction of its own.

    `keep_claim` runs last in every transaction. When it raises, nothing of that page is kept.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        keep_claim: Callable[[AsyncConnection], Awaitable[None]] | None = None,
    ) -> None:
        self._engine = engine
        self._keep_claim = keep_claim

    async def load_position(self, source: str, instance: str) -> str | None:
        async with self._engine.connect() as connection:
            return await DatabaseCheckpointStore(connection).load(source, instance)

    async def store_page(self, page: MappedPage) -> int:
        """Store the page and its position. Returns how many rows were written or deleted."""
        async with self._engine.begin() as connection:
            # First, so two readers of one source wait here and not halfway through each other.
            await _move_position(connection, page)
            changed = await _store_items(connection, page)
            await self._check_claim(connection)
        return changed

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
        async with self._engine.begin() as connection:
            # First, so an item that another reader stored since is not taken for a missing one.
            await DatabaseCheckpointStore(connection).check(source, instance, expected=expected)
            removed = await delete_missing(connection, source, instance, kept)
            await self._check_claim(connection)
        return removed

    async def _check_claim(self, connection: AsyncConnection) -> None:
        if self._keep_claim is not None:
            await self._keep_claim(connection)


async def _move_position(connection: AsyncConnection, page: MappedPage) -> None:
    positions = DatabaseCheckpointStore(connection)
    if page.cursor is None or page.cursor == page.expected:
        await positions.check(page.source, page.instance, expected=page.expected)
    else:
        await positions.save(page.source, page.instance, page.cursor, expected=page.expected)


async def _store_items(connection: AsyncConnection, page: MappedPage) -> int:
    if page.item_type is Record:
        written = await store_records(connection, page.items)
        return written + await delete_records(connection, page.deleted)
    written = await store_documents(connection, map(_as_one_chunk, page.items))
    return written + await delete_documents(connection, page.deleted)


def _as_one_chunk(document: Document) -> ChunkedDocument:
    # Storage needs at least one chunk. Splitting into passages will replace this.
    chunk = Chunk(passage=0, text=document.text, splitting_version=_WHOLE_TEXT)
    return ChunkedDocument(document=document, chunks=(chunk,))
