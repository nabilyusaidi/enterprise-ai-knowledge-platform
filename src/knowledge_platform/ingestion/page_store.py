"""Saves a page of records together with the position of its connector, in one transaction.

A connector may find changes by comparing the source with its position. A page that is stored in
part, and then fails, could leave items that no later read corrects.
"""

from collections.abc import AsyncIterator, Awaitable, Callable
from collections.abc import Set as AbstractSet
from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import MappedPage, StoredPage
from knowledge_platform.core import Document, Record
from knowledge_platform.storage import (
    DatabaseCheckpointStore,
    delete_missing_records,
    delete_records,
    store_records,
)


class DatabasePageStore:
    """A PageStore that saves each page of records in one transaction of its own.

    `keep_claim` runs last in every transaction. When it raises, nothing of that page is kept.
    A page of documents is a TypeError, because documents are not stored.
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

    async def store_page(self, page: MappedPage) -> StoredPage:
        """Store the page and its position."""
        _require_records(page.item_type)
        async with self._transaction() as connection:
            # First, so two readers of one source wait here and not halfway through each other.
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
        _require_records(item_type)
        async with self._transaction() as connection:
            # First, so an item that another reader stored since is not taken for a missing one.
            await DatabaseCheckpointStore(connection).check(source, instance, expected=expected)
            return await delete_missing_records(connection, source, instance, kept)

    @asynccontextmanager
    async def _transaction(self) -> AsyncIterator[AsyncConnection]:
        async with self._engine.begin() as connection:
            yield connection
            if self._keep_claim is not None:
                await self._keep_claim(connection)


def _require_records(item_type: type[Record] | type[Document]) -> None:
    if item_type is not Record:
        raise TypeError("only records can be stored")


async def _move_position(connection: AsyncConnection, page: MappedPage) -> None:
    positions = DatabaseCheckpointStore(connection)
    if page.cursor is None or page.cursor == page.expected:
        await positions.check(page.source, page.instance, expected=page.expected)
    else:
        await positions.save(page.source, page.instance, page.cursor, expected=page.expected)
