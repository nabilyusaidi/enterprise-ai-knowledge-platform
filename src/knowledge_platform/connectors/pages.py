"""What the runner needs from storage, so that it never imports storage itself."""

from collections.abc import Set as AbstractSet
from typing import Protocol

from knowledge_platform.core import Document, ReadOnlyModel, Record, SourceRef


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


class PageStore(Protocol):
    async def load_position(self, source: str, instance: str) -> str | None: ...

    async def store_page(self, page: MappedPage) -> int:
        """Store the page and its position together. Returns how many rows changed.

        Raises PositionMovedError, and stores nothing, when the saved position is not `expected`.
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
