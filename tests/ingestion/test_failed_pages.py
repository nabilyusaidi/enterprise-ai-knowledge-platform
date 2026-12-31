"""A page of documents that fails, while the source changes before the next try.

The file connector compares the source with its saved position. What a failed page left behind
would never be corrected, because the position does not know about it.
"""

from collections.abc import Iterable
from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import read_source
from knowledge_platform.core import Document, PackSource, RawItem
from knowledge_platform.ingestion import DatabasePageStore, page_store
from knowledge_platform.packs.wazuh.file_connector import FileConnector, FileItem
from knowledge_platform.storage import ChunkedDocument, store_documents
from knowledge_platform.storage.documents import documents

pytestmark = pytest.mark.anyio

type Item = tuple[str, str]  # The access label and the text.


def _map(raw: RawItem) -> Document:
    return Document(
        ref=raw.ref,
        kind="runbook",
        title=raw.ref.source_id,
        updated_at=datetime(2026, 12, 27, tzinfo=UTC),
        access_label=str(raw.payload["label"]),
        text=str(raw.payload["text"]),
    )


SOURCE = PackSource(source="runbooks", item_type=Document, mapping=_map)


class Folder:
    """The files of a source, which the test changes, and the real connector that reads them."""

    def __init__(self, items: dict[str, Item]) -> None:
        self.items = items
        self.connector = FileConnector(source="runbooks", instance="samples", read=self._read)

    def _read(self) -> list[FileItem]:
        return [
            FileItem(source_id=name, where=name, content={"label": label, "text": text})
            for name, (label, text) in self.items.items()
        ]


class FailingWrite:
    """The database goes away when it gets to the text "unlucky"."""

    down = True

    async def __call__(self, connection: AsyncConnection, items: Iterable[ChunkedDocument]) -> int:
        items = list(items)
        if self.down and any("unlucky" in item.document.text for item in items):
            raise ConnectionError
        return await store_documents(connection, items)


async def _stored(engine: AsyncEngine) -> dict[str, Item]:
    columns = (documents.c.source_id, documents.c.access_label, documents.c.text)
    async with engine.connect() as connection:
        return {
            name: (label, text) for name, label, text in await connection.execute(select(*columns))
        }


@pytest.mark.parametrize(
    "during",
    [
        {"a.md": ("soc", "The password is hunter2.")},
        {"b.md": ("soc", "Not for this place.")},
        {"a.md": None},
        {"a.md": ("everyone", "First version.")},
    ],
    ids=["a change", "a new file", "a removal", "a looser label"],
)
async def test_a_change_that_is_taken_back_after_a_failed_page_leaves_nothing(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, during: dict[str, Item | None]
) -> None:
    # Every document in a statement of its own.
    monkeypatch.setattr(page_store, "CHUNKS_PER_GROUP", 1)
    before = {"a.md": ("soc", "First version."), "k.md": ("soc", "Always here.")}
    folder, write = Folder(before), FailingWrite()
    monkeypatch.setattr(page_store, "store_documents", write)
    store = DatabasePageStore(app_engine, embedding_model="fake-model@1")
    await read_source(folder.connector, SOURCE, store)
    changed = {**before, **during, "z.md": ("soc", "An unlucky text.")}
    folder.items = {name: item for name, item in changed.items() if item is not None}
    with pytest.raises(ConnectionError):
        await read_source(folder.connector, SOURCE, store)
    assert await _stored(app_engine) == before

    folder.items = before | {"z.md": ("soc", "An unlucky text.")}
    write.down = False
    result = await read_source(folder.connector, SOURCE, store)

    assert await _stored(app_engine) == folder.items
    assert (result.stored, result.skipped) == (1, 0)


async def test_the_counts_after_a_failed_page_cover_the_whole_page(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(page_store, "CHUNKS_PER_GROUP", 1)
    text = "First version."
    folder = Folder(dict.fromkeys(("a.md", "b.md", "c.md", "d.md"), ("soc", text)))
    write = FailingWrite()
    monkeypatch.setattr(page_store, "store_documents", write)
    store = DatabasePageStore(app_engine, embedding_model="fake-model@1")
    await read_source(folder.connector, SOURCE, store)
    folder.items = {
        "a.md": ("soc", "Second version."),
        "b.md": ("admins", text),
        "c.md": ("soc", "#\n" * (page_store.MAX_CHUNKS_PER_DOCUMENT + 1)),
        "z.md": ("soc", "An unlucky text."),
    }
    with pytest.raises(ConnectionError):
        await read_source(folder.connector, SOURCE, store)

    write.down = False
    result = await read_source(folder.connector, SOURCE, store)

    # Changed text, changed label, refused with an older version, new and removed.
    assert (result.stored, result.skipped) == (5, 1)
    folder.items.pop("c.md")
    assert await _stored(app_engine) == folder.items
