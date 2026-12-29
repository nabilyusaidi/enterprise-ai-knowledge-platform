"""What the runner needs from storage, so that it never imports storage itself."""

from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import Protocol

from knowledge_platform.core import Document, MappingError, ReadOnlyModel, Record, SourceRef


class MappedPage(ReadOnlyModel):
    """One page, ready to store. `expected` is the position the page was read from.

    `cursor` is the position after the page, or None when the source gave none to save.
    """

    source: str
    instance: str
    item_type: type[Record] | type[Document]
    items: tuple[Record | Document, ...]
    deleted: tuple[SourceRef, ...]
    expected: str | None
    cursor: str | None


class ReadStoppedError(Exception):
    """The store was asked to stop before the page was complete. Nothing of it is stored."""


@dataclass(frozen=True)
class StoredPage:
    """What storing a page did: how many rows changed, and which items could not be used."""

    changed: int
    refused: tuple[MappingError, ...] = ()


class PageStore(Protocol):
    async def load_position(self, source: str, instance: str) -> str | None: ...

    async def store_page(self, page: MappedPage) -> StoredPage:
        """Store the page and its position together. When this raises, nothing is stored.

        An item that can never be stored is refused, and the rest of the page is kept.
        Raises PositionMovedError when the saved position is not `expected`, or when another
        reader changed an item of the page meanwhile. Raises ReadStoppedError when the reader has
        to stop.
        """
        ...

    async def remove_missing(
        self,
        source: str,
        instance: str,
        item_type: type[Record] | type[Document],
        kept: AbstractSet[str],
        *,
        expected: str | None,
    ) -> int:
        """Delete the stored items of this source whose source id is not in `kept`.

        Raises PositionMovedError, and deletes nothing, when the saved position is not
        `expected`: another reader may have stored an item since.
        """
        ...
