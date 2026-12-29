"""Reads one source page by page: fetch, check, map and store, until there is nothing more."""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256

from knowledge_platform.connectors.pages import MappedPage, PageStore, ReadStoppedError
from knowledge_platform.core import (
    Connector,
    ConnectorError,
    Document,
    FetchPage,
    MappingError,
    PackSource,
    RawItem,
    Record,
    TemporaryConnectorError,
)

FETCH_LIMIT_SECONDS = 120
MAX_SKIPPED_LINES = 20

logger = logging.getLogger(__name__)


class PageRefusedError(ConnectorError):
    """The connector gave a page of another source, or one that would be read for ever."""


@dataclass(frozen=True)
class ReadResult:
    """What one read did. `completed` is false when it was asked to stop before the last page."""

    pages: int
    stored: int
    removed: int
    skipped: int
    completed: bool


async def read_source(
    connector: Connector,
    source: PackSource,
    store: PageStore,
    *,
    from_start: bool = False,
    remove_missing: bool = False,
    fetch_limit_seconds: float = FETCH_LIMIT_SECONDS,
    should_stop: Callable[[], bool] = lambda: False,
) -> ReadResult:
    """Read from the saved position, or from the start, up to the newest page.

    `remove_missing` deletes stored items that the source did not give. Use it only for a source
    that always gives everything it has. Errors of the connector and the store are passed on;
    the pages before them stay stored.
    """
    if remove_missing and not from_start:
        raise ValueError("remove_missing needs from_start, or it would delete unchanged items")
    if connector.source != source.source:
        raise ValueError(f"a connector of {connector.source!r} cannot read {source.source!r}")

    expected = await store.load_position(connector.source, connector.instance)
    cursor = None if from_start else expected
    pages = stored = skipped = 0
    kept: set[str] = set()
    # Fingerprints, because a cursor can be large.
    seen = {_fingerprint(cursor)}
    while True:
        page = await _fetch(connector, cursor, fetch_limit_seconds)
        _check_page(connector, page)
        after = _fingerprint(page.cursor)
        if page.has_more and after in seen:
            raise PageRefusedError(f"{connector.source}: the cursor did not move, or went back")
        seen.add(after)
        items, failures = _map_items(source, page.items)
        # Nothing to write when the source had no news. Items that failed still move the position.
        if items or page.deleted or page.cursor not in (None, expected):
            mapped = MappedPage(
                source=connector.source,
                instance=connector.instance,
                item_type=source.item_type,
                items=items,
                deleted=page.deleted,
                expected=expected,
                cursor=page.cursor,
            )
            try:
                saved = await store.store_page(mapped)
            except ReadStoppedError:
                completed = False
                break
            stored += saved.changed
            failures += saved.refused
        # Only now, so a page that is tried again does not report the same items every time.
        _report(failures, already_skipped=skipped)
        pages += 1
        skipped += len(failures)
        if page.cursor is not None:
            expected = page.cursor
        if remove_missing:
            kept.difference_update(ref.source_id for ref in page.deleted)
            kept.update(raw.ref.source_id for raw in page.items)
        completed = not page.has_more
        if completed or should_stop():
            break
        cursor = page.cursor

    if skipped > MAX_SKIPPED_LINES:
        logger.warning(
            "Items skipped source=%s instance=%s total=%d",
            connector.source,
            connector.instance,
            skipped,
        )
    removed = 0
    if remove_missing and completed:
        if not kept:
            raise ConnectorError(f"{connector.source}: gave no items, so nothing was removed")
        removed = await store.remove_missing(
            connector.source, connector.instance, source.item_type, kept, expected=expected
        )
    return ReadResult(
        pages=pages, stored=stored, removed=removed, skipped=skipped, completed=completed
    )


async def _fetch(connector: Connector, cursor: str | None, limit_seconds: float) -> FetchPage:
    limit = asyncio.timeout(limit_seconds)
    try:
        async with limit:
            return await connector.fetch(cursor)
    except TimeoutError:
        if not limit.expired():
            raise
        raise TemporaryConnectorError(f"{connector.source}: a page took too long") from None


def _fingerprint(cursor: str | None) -> bytes:
    return b"" if cursor is None else sha256(cursor.encode()).digest()


def _check_page(connector: Connector, page: FetchPage) -> None:
    # FetchPage already checks that all refs share one source and instance.
    first = next(iter((*(item.ref for item in page.items[:1]), *page.deleted[:1])), None)
    if first and (first.source, first.instance) != (connector.source, connector.instance):
        raise PageRefusedError(f"{connector.source}: the page came from another source")


def _map_items(
    source: PackSource, raw_items: tuple[RawItem, ...]
) -> tuple[tuple[Record | Document, ...], list[MappingError]]:
    items: list[Record | Document] = []
    failures: list[MappingError] = []
    for raw in raw_items:
        try:
            items.append(source.map(raw))
        except MappingError as error:
            failures.append(error)
    return tuple(items), failures


def _report(failures: list[MappingError], *, already_skipped: int) -> None:
    for error in failures[: max(0, MAX_SKIPPED_LINES - already_skipped)]:
        logger.warning("Item skipped: %s", error)
