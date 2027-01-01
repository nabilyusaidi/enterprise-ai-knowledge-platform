"""A page of records that fails, while the source changes before the next try.

The file connector compares the source with its saved position. What a failed page left behind
would never be corrected, because the position does not know about it.
"""

from collections.abc import Iterable

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import read_source
from knowledge_platform.core import PackSource, RawItem, Record
from knowledge_platform.ingestion import DatabasePageStore, page_store
from knowledge_platform.packs.wazuh.file_connector import FileConnector, FileItem
from knowledge_platform.storage import store_records
from knowledge_platform.storage.records import records

pytestmark = pytest.mark.anyio

type Item = tuple[str, str]  # The access label and the title.


def _map(raw: RawItem) -> Record:
    title = str(raw.payload["title"])
    if title == "broken":
        raise ValueError
    return Record(
        ref=raw.ref,
        kind="asset",
        title=title,
        access_label=str(raw.payload["label"]),
        occurred_at=None,
    )


SOURCE = PackSource(source="assets", item_type=Record, mapping=_map)


class Folder:
    """The files of a source, which the test changes, and the real connector that reads them."""

    def __init__(self, items: dict[str, Item]) -> None:
        self.items = items
        self.connector = FileConnector(source="assets", instance="samples", read=self._read)

    def _read(self) -> list[FileItem]:
        return [
            FileItem(source_id=name, where=name, content={"label": label, "title": title})
            for name, (label, title) in self.items.items()
        ]


class FailingWrite:
    """The database goes away after it wrote a page with the title "unlucky"."""

    down = True

    async def __call__(self, connection: AsyncConnection, items: Iterable[Record]) -> int:
        items = list(items)
        changed = await store_records(connection, items)
        if self.down and any("unlucky" in item.title for item in items):
            raise ConnectionError
        return changed


async def _stored(engine: AsyncEngine) -> dict[str, Item]:
    columns = (records.c.source_id, records.c.access_label, records.c.title)
    async with engine.connect() as connection:
        rows = await connection.execute(select(*columns))
        return {name: (label, title) for name, label, title in rows}


@pytest.mark.parametrize(
    "during",
    [
        {"a": ("soc", "The password is hunter2.")},
        {"b": ("soc", "Not for this place.")},
        {"a": None},
        {"a": ("everyone", "First version.")},
    ],
    ids=["a change", "a new file", "a removal", "a looser label"],
)
async def test_a_change_that_is_taken_back_after_a_failed_page_leaves_nothing(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, during: dict[str, Item | None]
) -> None:
    before = {"a": ("soc", "First version."), "k": ("soc", "Always here.")}
    folder, write = Folder(before), FailingWrite()
    monkeypatch.setattr(page_store, "store_records", write)
    store = DatabasePageStore(app_engine)
    await read_source(folder.connector, SOURCE, store)
    changed = {**before, **during, "z": ("soc", "An unlucky title.")}
    folder.items = {name: item for name, item in changed.items() if item is not None}
    with pytest.raises(ConnectionError):
        await read_source(folder.connector, SOURCE, store)
    assert await _stored(app_engine) == before

    folder.items = before | {"z": ("soc", "An unlucky title.")}
    write.down = False
    result = await read_source(folder.connector, SOURCE, store)

    assert await _stored(app_engine) == folder.items
    assert (result.stored, result.skipped) == (1, 0)


async def test_the_counts_after_a_failed_page_cover_the_whole_page(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    title = "First version."
    folder = Folder(dict.fromkeys(("a", "b", "c", "d"), ("soc", title)))
    write = FailingWrite()
    monkeypatch.setattr(page_store, "store_records", write)
    store = DatabasePageStore(app_engine)
    await read_source(folder.connector, SOURCE, store)
    folder.items = {
        "a": ("soc", "Second version."),
        "b": ("admins", title),
        "c": ("soc", "broken"),
        "z": ("soc", "An unlucky title."),
    }
    with pytest.raises(ConnectionError):
        await read_source(folder.connector, SOURCE, store)

    write.down = False
    result = await read_source(folder.connector, SOURCE, store)

    # Changed title, changed label, new and removed. The item that cannot be mapped is skipped.
    assert (result.stored, result.skipped) == (4, 1)
    assert await _stored(app_engine) == folder.items | {"c": ("soc", title)}
