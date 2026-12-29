"""Finds what changed in a small set of files, and gives it to the engine page by page."""

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import islice
from typing import Annotated, Literal

from pydantic import Field, JsonValue, ValidationError

from knowledge_platform.core import (
    ConnectorError,
    FetchPage,
    RawItem,
    ReadOnlyModel,
    RequiredText,
    SourceRef,
    TemporaryConnectorError,
)

PAGE_SIZE = 100
# Every page reads all files again and the cursor lists every item, so this is for small sets.
MAX_ITEMS = 10_000
READ_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class FileItem:
    """One item read from a file. `where` names its place for error messages.

    `extra` goes into the payload too, but a change in it does not count as a change of the item.
    """

    source_id: str
    where: str
    content: Mapping[str, JsonValue] = field(repr=False)
    extra: Mapping[str, JsonValue] = field(default_factory=dict, repr=False)


class _Position(ReadOnlyModel):
    """What the cursor holds: every item handed out so far, with a fingerprint of its content."""

    version: Literal[1] = 1
    items: dict[Annotated[RequiredText, Field(max_length=512)], str]


class FileConnector:
    """Reads one source from files. `read` returns every item that the files hold now."""

    def __init__(
        self,
        *,
        source: str,
        instance: str,
        read: Callable[[], Sequence[FileItem]],
        page_size: int = PAGE_SIZE,
        read_timeout: float = READ_TIMEOUT_SECONDS,
    ) -> None:
        if page_size < 1:
            raise ValueError("page_size must be at least 1")
        # Checks both names now, and not at the first fetch.
        SourceRef(source=source, instance=instance, source_id="any")
        self._source = source
        self._instance = instance
        self._read = read
        self._page_size = page_size
        self._read_timeout = read_timeout

    @property
    def source(self) -> str:
        return self._source

    @property
    def instance(self) -> str:
        return self._instance

    async def fetch(self, cursor: str | None) -> FetchPage:
        """Return items that are new, changed or removed since `cursor`.

        Starting from None reports no removed items, because the cursor holds the earlier list.
        """
        try:
            async with asyncio.timeout(self._read_timeout):
                return await asyncio.to_thread(self._next_page, cursor)
        except TimeoutError:
            raise TemporaryConnectorError(
                f"{self._source}: reading the files took too long"
            ) from None

    def _next_page(self, cursor: str | None) -> FetchPage:
        known = {} if cursor is None else self._items_in(cursor)
        current = self._read_items()
        fingerprints = {source_id: _fingerprint(item) for source_id, item in current.items()}
        removed = [source_id for source_id in known if source_id not in current]
        changed = [
            source_id
            for source_id, fingerprint in fingerprints.items()
            if known.get(source_id) != fingerprint
        ]
        if cursor is not None and not removed and not changed:
            return FetchPage(items=(), deleted=(), cursor=cursor, has_more=False)

        page_removed = removed[: self._page_size]
        page_changed = list(islice(changed, self._page_size - len(page_removed)))
        gone = set(page_removed)
        handed_out = {
            source_id: fingerprint
            for source_id, fingerprint in known.items()
            if source_id not in gone
        } | {source_id: fingerprints[source_id] for source_id in page_changed}
        return FetchPage(
            items=tuple(self._raw_item(current[source_id]) for source_id in page_changed),
            deleted=tuple(self._ref(source_id) for source_id in page_removed),
            cursor=_Position(items=handed_out).model_dump_json(),
            has_more=len(page_removed) + len(page_changed) < len(removed) + len(changed),
        )

    def _items_in(self, cursor: str) -> dict[str, str]:
        try:
            return _Position.model_validate_json(cursor).items
        except ValidationError:
            raise ConnectorError(f"{self._source}: the saved position cannot be read") from None

    def _read_items(self) -> dict[str, FileItem]:
        items: dict[str, FileItem] = {}
        for item in self._read():
            if item.source_id in items:
                first = items[item.source_id].where
                raise ConnectorError(f"{item.where}: has the same id as {first}")
            items[item.source_id] = item
        if not items:
            # Treating this as "everything was removed" would empty the platform after a failed
            # mount or a wrong path.
            raise ConnectorError(f"{self._source}: the files hold no items")
        if len(items) > MAX_ITEMS:
            raise ConnectorError(f"{self._source}: more than {MAX_ITEMS} items")
        return items

    def _raw_item(self, item: FileItem) -> RawItem:
        try:
            return RawItem(ref=self._ref(item.source_id), payload={**item.content, **item.extra})
        except ValidationError:
            raise ConnectorError(f"{item.where}: the id or a value cannot be used") from None

    def _ref(self, source_id: str) -> SourceRef:
        return SourceRef(source=self._source, instance=self._instance, source_id=source_id)


def _fingerprint(item: FileItem) -> str:
    try:
        text = json.dumps(item.content, sort_keys=True)
    except RecursionError:
        raise ConnectorError(f"{item.where}: is nested too deeply") from None
    return sha256(text.encode()).hexdigest()
