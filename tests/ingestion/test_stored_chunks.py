"""How the page store turns documents into chunks with embeddings."""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import pytest
from fake_embedder import FakeEmbedder
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from wazuh_samples import ALERT_RECORDS, RUNBOOK_DOCUMENTS

from knowledge_platform.connectors import MappedPage, ReadStoppedError, StoredPage
from knowledge_platform.core import Document, PositionMovedError, Record, SourceRef
from knowledge_platform.embedding import (
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
)
from knowledge_platform.ingestion import DatabasePageStore, page_store, split_text
from knowledge_platform.storage import (
    Chunk,
    ChunkedDocument,
    ClaimLostError,
    load_documents,
    store_documents,
)

pytestmark = pytest.mark.anyio

TEXT = "Intro.\n\n# Check\n\nLook at the logs.\n\n## Rules\n\n5710"


def make_document(source_id: str = "a.md", **changes: Any) -> Document:  # noqa: ANN401
    values = {
        "ref": SourceRef(source="runbooks", instance="samples", source_id=source_id),
        "kind": "runbook",
        "title": "Failed logins",
        "updated_at": datetime(2026, 12, 27, tzinfo=UTC),
        "access_label": "soc",
        "text": TEXT,
        "metadata": {},
    }
    return Document(**(values | changes))


def make_page(*items: Document | Record, **changes: Any) -> MappedPage:  # noqa: ANN401
    values = {
        "source": "runbooks",
        "instance": "samples",
        "item_type": Document,
        "items": items,
        "deleted": (),
        "expected": None,
        "cursor": None,
    }
    return MappedPage(**(values | changes))


async def stored(engine: AsyncEngine, *items: Document) -> list[ChunkedDocument | None]:
    async with engine.connect() as connection:
        found = await load_documents(connection, [item.ref for item in items])
    return [found.get(item.ref) for item in items]


class PickyEmbedder(FakeEmbedder):
    """Refuses a whole call when one text holds the word "long", as the real server does."""

    async def embed_documents(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        embeddings = await super().embed_documents(texts)
        if any("long" in text for text in texts):
            raise TextTooLongError("texts 1 to 2 of 2")
        return embeddings


class HookedEmbedder(FakeEmbedder):
    """Runs a step of the test while the page store waits for embeddings."""

    def __init__(self, step: Callable[[], Awaitable[None]]) -> None:
        super().__init__()
        self._step = step

    async def embed_documents(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        await self._step()
        return await super().embed_documents(texts)


async def test_every_passage_is_stored_with_its_section_and_embedding(
    app_engine: AsyncEngine,
) -> None:
    embedder = FakeEmbedder()
    document = make_document()

    result = await DatabasePageStore(app_engine, embedder).store_page(make_page(document))

    (found,) = await stored(app_engine, document)
    assert result == StoredPage(changed=1)
    assert found.document == document
    assert [(chunk.passage, chunk.section, chunk.text) for chunk in found.chunks] == [
        (0, None, "Intro."),
        (1, "Check", "# Check\n\nLook at the logs."),
        (2, "Check > Rules", "## Rules\n\n5710"),
    ]
    assert {chunk.embedding_model for chunk in found.chunks} == {embedder.model_version}
    assert embedder.document_calls == [
        (
            "Failed logins\n\nIntro.",
            "Failed logins > Check\n\n# Check\n\nLook at the logs.",
            "Failed logins > Check > Rules\n\n## Rules\n\n5710",
        )
    ]
    for chunk, sent in zip(found.chunks, embedder.document_calls[0], strict=True):
        ((*expected,),) = await FakeEmbedder().embed_documents([sent])
        assert chunk.embedding == pytest.approx(expected)


@pytest.mark.parametrize(
    ("title", "text", "start"),
    [
        ("Guide", "# Guide\n\nx", "Guide\n\n#"),
        ("Guide", "# Guide\n\n## Do\n\nx", "Guide > Do\n\n#"),
        ("Guide", "# Guidelines\n\nx", "Guide > Guidelines\n\n#"),
    ],
)
async def test_the_title_is_embedded_once(
    app_engine: AsyncEngine, title: str, text: str, start: str
) -> None:
    embedder = FakeEmbedder()

    await DatabasePageStore(app_engine, embedder).store_page(
        make_page(make_document(title=title, text=text))
    )

    ((embedded,),) = embedder.document_calls
    assert embedded.startswith(start)


async def test_every_runbook_is_stored_and_a_rerun_embeds_nothing(app_engine: AsyncEngine) -> None:
    embedder = FakeEmbedder()
    store = DatabasePageStore(app_engine, embedder)
    page = make_page(*RUNBOOK_DOCUMENTS)

    first = await store.store_page(page)
    calls = len(embedder.document_calls)
    second = await store.store_page(page)

    assert (first.changed, second.changed) == (8, 0)
    assert len(embedder.document_calls) == calls
    for document, found in zip(
        RUNBOOK_DOCUMENTS, await stored(app_engine, *RUNBOOK_DOCUMENTS), strict=True
    ):
        assert [chunk.text for chunk in found.chunks] == [
            passage.text for passage in split_text(document.text)
        ]


@pytest.mark.parametrize(
    "changes",
    [
        {"access_label": "admins"},
        {"kind": "article"},
        {"metadata": {"rules": ("5710",)}},
        {"updated_at": datetime(2026, 12, 28, tzinfo=UTC)},
    ],
    ids=str,
)
async def test_other_details_are_saved_without_new_embeddings(
    app_engine: AsyncEngine, changes: dict[str, Any]
) -> None:
    embedder = FakeEmbedder()
    store = DatabasePageStore(app_engine, embedder)
    await store.store_page(make_page(make_document()))
    (before,) = await stored(app_engine, make_document())
    changed = make_document(**changes)

    result = await store.store_page(make_page(changed))

    assert result.changed == 1
    assert len(embedder.document_calls) == 1
    assert await stored(app_engine, changed) == [
        ChunkedDocument(document=changed, chunks=before.chunks)
    ]


@pytest.mark.parametrize("changed", ["title", "text", "model", "splitting"])
async def test_a_change_that_counts_replaces_every_chunk(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, changed: str
) -> None:
    other = make_document("other.md")
    embedder = FakeEmbedder()
    store = DatabasePageStore(app_engine, embedder)
    await store.store_page(make_page(make_document(), other))
    embedder.document_calls.clear()
    document = make_document()
    match changed:
        case "title":
            document = make_document(title="Logins")
        case "text":
            document = make_document(text="Only this.")
        case "model":
            embedder.model_version = "fake-model@2"
        case "splitting":
            monkeypatch.setattr(page_store, "CHUNK_VERSION", "new")

    result = await store.store_page(make_page(document))

    (found, untouched) = await stored(app_engine, document, other)
    assert result.changed == 1
    assert len(embedder.document_calls) == 1
    assert found.document == document
    assert len(found.chunks) == (1 if changed == "text" else 3)
    assert {chunk.embedding_model for chunk in found.chunks} == {embedder.model_version}
    assert {chunk.splitting_version for chunk in found.chunks} == {page_store.CHUNK_VERSION}
    assert untouched.chunks[0].embedding_model == "fake-model@1"


async def test_a_document_stored_whole_gets_chunks_and_embeddings(app_engine: AsyncEngine) -> None:
    document = make_document()
    whole = Chunk(passage=0, text=document.text, splitting_version="whole-text")
    async with app_engine.begin() as connection:
        await store_documents(connection, [ChunkedDocument(document=document, chunks=(whole,))])

    await DatabasePageStore(app_engine, FakeEmbedder()).store_page(make_page(document))

    (found,) = await stored(app_engine, document)
    assert len(found.chunks) == 3
    assert all(chunk.embedding for chunk in found.chunks)


async def test_records_make_no_embedding_call(app_engine: AsyncEngine) -> None:
    embedder = FakeEmbedder(error=TemporaryEmbeddingError("down"))
    page = make_page(*ALERT_RECORDS[:3], source="wazuh", instance="lab", item_type=Record)

    result = await DatabasePageStore(app_engine, embedder).store_page(page)

    assert result.changed == 3
    assert embedder.document_calls == []


@pytest.mark.parametrize("error", [TemporaryEmbeddingError("down"), EmbeddingError("wrong model")])
async def test_a_failure_of_the_server_stores_nothing_and_keeps_the_position(
    app_engine: AsyncEngine, error: EmbeddingError
) -> None:
    embedder = FakeEmbedder()
    store = DatabasePageStore(app_engine, embedder)
    old, new = make_document("old.md"), make_document("new.md")
    await store.store_page(make_page(old, cursor="1"))
    embedder.error = error

    with pytest.raises(type(error)):
        await store.store_page(
            make_page(new, make_document("old.md", title="b"), expected="1", cursor="2")
        )

    assert [found and found.document for found in await stored(app_engine, old, new)] == [
        old,
        None,
    ]
    assert await store.load_position("runbooks", "samples") == "1"


async def test_a_model_with_another_size_is_refused_before_any_call(
    app_engine: AsyncEngine,
) -> None:
    embedder = FakeEmbedder(dimensions=8)

    with pytest.raises(EmbeddingError, match="8 numbers"):
        await DatabasePageStore(app_engine, embedder).store_page(make_page(make_document()))

    assert embedder.document_calls == []


async def test_a_text_that_is_too_long_holds_up_no_other_document(app_engine: AsyncEngine) -> None:
    before, after = make_document("a.md"), make_document("c.md")
    refused = make_document("b.md", text="A long story.")
    store = DatabasePageStore(app_engine, PickyEmbedder())

    result = await store.store_page(make_page(before, refused, after, cursor="1"))

    assert result.changed == 2
    assert [error.ref for error in result.refused] == [refused.ref]
    assert "long story" not in str(result.refused[0])
    assert [item is not None for item in await stored(app_engine, before, refused, after)] == [
        True,
        False,
        True,
    ]
    assert await store.load_position("runbooks", "samples") == "1"


async def test_a_document_with_too_many_chunks_is_refused_before_any_call(
    app_engine: AsyncEngine,
) -> None:
    embedder = FakeEmbedder()
    limit = page_store.MAX_CHUNKS_PER_DOCUMENT
    fits = make_document("a.md", text="#\n" * limit)
    refused = make_document("b.md", text="#\n" * (limit + 1))

    result = await DatabasePageStore(app_engine, embedder).store_page(make_page(refused, fits))

    assert (result.changed, [error.ref for error in result.refused]) == (1, [refused.ref])
    assert f"more than {limit} chunks" in str(result.refused[0])
    assert sum(map(len, embedder.document_calls)) == limit


async def test_each_call_fits_one_request_and_renews_the_claim(app_engine: AsyncEngine) -> None:
    steps = []

    async def renew(_connection: AsyncConnection) -> None:
        steps.append("renewed")

    async def note() -> None:
        steps.append("called")

    embedder = HookedEmbedder(note)
    embedder.batch_size = 2
    document = make_document()

    await DatabasePageStore(app_engine, embedder, keep_claim=renew).store_page(make_page(document))

    assert [len(call) for call in embedder.document_calls] == [2, 1]
    assert len((await stored(app_engine, document))[0].chunks) == 3
    # The last one is in the transaction that stores the page.
    assert steps == [*["called", "renewed"] * 2, "renewed"]


async def test_a_refused_call_renews_the_claim_too(app_engine: AsyncEngine) -> None:
    renewals = 0

    async def renew(_connection: AsyncConnection) -> None:
        nonlocal renewals
        renewals += 1

    embedder = PickyEmbedder()
    items = [make_document(f"{number}.md", text="A long story.") for number in range(3)]

    await DatabasePageStore(app_engine, embedder, keep_claim=renew).store_page(make_page(*items))

    assert renewals == len(items) + 1


@pytest.mark.parametrize("renewals", [1, 2], ids=["while embedding", "at the end"])
async def test_a_lost_claim_keeps_nothing_of_the_page(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, renewals: int
) -> None:
    kept, refused, gone = (make_document(name) for name in ("a.md", "b.md", "c.md"))
    await DatabasePageStore(app_engine, FakeEmbedder()).store_page(
        make_page(kept, refused, gone, cursor="1")
    )
    embedder = FakeEmbedder()
    left = renewals

    async def lose(_connection: AsyncConnection) -> None:
        nonlocal left
        left -= 1
        if left == 0:
            raise ClaimLostError

    store = DatabasePageStore(app_engine, embedder, keep_claim=lose)
    many = "#\n" * (page_store.MAX_CHUNKS_PER_DOCUMENT + 1)
    page = make_page(
        make_document("a.md", access_label="admins"),
        make_document("b.md", text=many),
        make_document("new.md"),
        deleted=(gone.ref,),
        expected="1",
        cursor="2",
    )
    with pytest.raises(ClaimLostError):
        await store.store_page(page)

    assert len(embedder.document_calls) == 1
    found = await stored(app_engine, kept, refused, gone, make_document("new.md"))
    assert [item and item.document for item in found] == [kept, refused, gone, None]
    assert await store.load_position("runbooks", "samples") == "1"
    assert caplog.messages == []


async def test_a_slow_server_counts_as_a_temporary_failure(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(page_store, "CALL_LIMIT_SECONDS", 0.05)

    async def hang() -> None:
        await asyncio.sleep(30)

    store = DatabasePageStore(app_engine, HookedEmbedder(hang))
    with pytest.raises(TemporaryEmbeddingError, match="too long to answer"):
        await store.store_page(make_page(make_document()))


async def test_no_connection_is_held_while_waiting_for_embeddings(app_engine: AsyncEngine) -> None:
    in_use = []

    async def look() -> None:
        in_use.append(app_engine.pool.checkedout())

    await DatabasePageStore(app_engine, HookedEmbedder(look)).store_page(
        make_page(make_document())
    )

    assert in_use == [0]


@pytest.mark.parametrize("position", [None, "1"])
@pytest.mark.parametrize(
    "newer",
    [
        {"access_label": "admins"},
        {"metadata": {"rules": ("5710",)}},
        {"updated_at": datetime(2026, 12, 28, tzinfo=UTC)},
        {"text": "Newer."},
        None,
    ],
    ids=["label", "metadata", "date", "text", "removed"],
)
@pytest.mark.parametrize("refused", [False, True], ids=["kept", "refused"])
async def test_an_older_page_never_replaces_what_another_reader_stored_since(
    app_engine: AsyncEngine, position: str | None, newer: dict[str, Any] | None, *, refused: bool
) -> None:
    first = make_document()
    plain = DatabasePageStore(app_engine, FakeEmbedder())
    await plain.store_page(make_page(first, cursor=position))
    after = None if newer is None else make_document(**newer)

    async def interfere() -> None:
        # Without a new position, which would be noticed anyway.
        changes = {"deleted": (first.ref,)} if after is None else {}
        items = () if after is None else (after,)
        await plain.store_page(make_page(*items, expected=position, **changes))

    many = "#\n" * (page_store.MAX_CHUNKS_PER_DOCUMENT + 1)
    older = make_document(text=many) if refused else make_document(kind="article")
    page = make_page(older, make_document("new.md"), expected=position, cursor="2")
    with pytest.raises(PositionMovedError):
        await DatabasePageStore(app_engine, HookedEmbedder(interfere)).store_page(page)

    found = await stored(app_engine, first, make_document("new.md"))
    assert [item and item.document for item in found] == [after, None]
    assert await plain.load_position("runbooks", "samples") == position


async def test_a_reader_whose_position_was_moved_writes_nothing_more(
    app_engine: AsyncEngine,
) -> None:
    plain = DatabasePageStore(app_engine, FakeEmbedder())
    newer = make_document(text="Newer.")

    async def interfere() -> None:
        await plain.store_page(make_page(newer, cursor="2"))

    with pytest.raises(PositionMovedError):
        await DatabasePageStore(app_engine, HookedEmbedder(interfere)).store_page(
            make_page(make_document(text="Older."), cursor="1")
        )

    assert (await stored(app_engine, newer))[0].document == newer


async def test_two_readers_of_one_page_do_not_block_each_other_for_ever(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(page_store, "CHUNKS_PER_GROUP", 3)
    items = [make_document(f"{number}.md") for number in range(6)]
    pages = make_page(*items, cursor="1"), make_page(*reversed(items), cursor="1")
    stores = [DatabasePageStore(app_engine, FakeEmbedder()) for _ in pages]

    async with asyncio.timeout(20):
        results = await asyncio.gather(
            *(store.store_page(page) for store, page in zip(stores, pages, strict=True)),
            return_exceptions=True,
        )

    kinds = sorted(type(result).__name__ for result in results)
    assert kinds == ["PositionMovedError", "StoredPage"]
    assert None not in await stored(app_engine, *items)


async def test_a_large_page_is_written_in_several_statements_of_one_transaction(
    app_engine: AsyncEngine,
) -> None:
    limit = page_store.MAX_CHUNKS_PER_DOCUMENT
    items = [make_document(f"{number}.md", text="#\n" * limit) for number in range(3)]
    steps = []

    def note(_connection: object, _cursor: object, statement: str, *_: object) -> None:
        if statement.startswith(("INSERT INTO chunks", "INSERT INTO connector_positions")):
            steps.append(statement.split()[2])

    event.listen(app_engine.sync_engine, "before_cursor_execute", note)
    event.listen(app_engine.sync_engine, "commit", lambda _connection: steps.append("commit"))

    result = await DatabasePageStore(app_engine, FakeEmbedder()).store_page(
        make_page(*items, cursor="1")
    )

    assert result.changed == 3
    assert steps == ["connector_positions", "chunks", "chunks", "chunks", "commit"]
    assert [len(item.chunks) for item in await stored(app_engine, *items)] == [limit] * 3


def test_the_largest_document_fits_in_one_group() -> None:
    assert page_store.CHUNKS_PER_GROUP >= page_store.MAX_CHUNKS_PER_DOCUMENT


@pytest.mark.parametrize(
    "text",
    ["A long story.", "#\n" * (page_store.MAX_CHUNKS_PER_DOCUMENT + 1)],
    ids=["long text", "many chunks"],
)
async def test_a_refused_document_loses_its_older_version(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, text: str
) -> None:
    store = DatabasePageStore(app_engine, PickyEmbedder())
    old = make_document(access_label="everyone")
    await store.store_page(make_page(old))

    result = await store.store_page(
        make_page(make_document(access_label="admins", text=text), cursor="1")
    )

    assert await stored(app_engine, old) == [None]
    assert [error.ref for error in result.refused] == [old.ref]
    assert await store.load_position("runbooks", "samples") == "1"
    (line,) = caplog.messages
    assert "The older version was removed" in line
    assert "'runbooks' 'samples' 'a.md'" in line


async def test_a_page_that_fails_at_its_last_call_changes_nothing(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    embedder = PickyEmbedder()
    store = DatabasePageStore(app_engine, embedder)
    names = ("a.md", "b.md", "c.md", "d.md")
    old = [make_document(name) for name in names]
    await store.store_page(make_page(*old, cursor="1"))
    page = make_page(
        make_document("a.md", access_label="admins"),
        make_document("b.md", text="A long story."),
        make_document("c.md", text="Changed."),
        make_document("last.md"),
        deleted=(old[3].ref,),
        expected="1",
        cursor="2",
    )
    embedder.document_calls.clear()
    embed = embedder.embed_documents

    async def fail_at_the_last(texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        if len(embedder.document_calls) == 2:
            raise TemporaryEmbeddingError("down")
        return await embed(texts)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(embedder, "embed_documents", fail_at_the_last)
        with pytest.raises(TemporaryEmbeddingError):
            await store.store_page(page)

    found = await stored(app_engine, *old, page.items[3])
    assert [item and item.document for item in found] == [*old, None]
    assert await store.load_position("runbooks", "samples") == "1"
    assert caplog.messages == []

    result = await store.store_page(page)

    found = await stored(app_engine, *page.items, old[3])
    assert [item and item.document for item in found] == [
        page.items[0],
        None,
        page.items[2],
        page.items[3],
        None,
    ]
    assert (result.changed, len(result.refused)) == (5, 1)
    assert await store.load_position("runbooks", "samples") == "2"
    (line,) = caplog.messages
    assert "The older version was removed" in line


async def test_the_check_for_changes_reads_no_embedding(app_engine: AsyncEngine) -> None:
    store = DatabasePageStore(app_engine, FakeEmbedder())
    await store.store_page(make_page(make_document()))
    statements = []
    event.listen(
        app_engine.sync_engine,
        "before_cursor_execute",
        lambda _connection, _cursor, statement, *_: statements.append(statement),
    )

    await store.store_page(make_page(make_document(access_label="admins")))

    assert not [statement for statement in statements if "chunks.embedding " in statement]
    assert not [statement for statement in statements if "chunks.embedding AS" in statement]
    assert not [statement for statement in statements if "INTO chunks" in statement]


async def test_a_stop_between_two_calls_keeps_nothing_of_the_page(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(page_store, "CHUNKS_PER_GROUP", 3)
    embedder = FakeEmbedder()
    embedder.batch_size = 2
    store = DatabasePageStore(
        app_engine, embedder, should_stop=lambda: len(embedder.document_calls) >= 3
    )
    first, second = make_document("a.md"), make_document("b.md")

    with pytest.raises(ReadStoppedError):
        await store.store_page(make_page(first, second, cursor="1"))

    assert len(embedder.document_calls) == 3
    assert await stored(app_engine, first, second) == [None, None]
    assert await store.load_position("runbooks", "samples") is None


async def test_a_cancelled_page_leaves_nothing_half_done(app_engine: AsyncEngine) -> None:
    waiting = asyncio.Event()

    async def hang() -> None:
        waiting.set()
        await asyncio.sleep(30)

    store = DatabasePageStore(app_engine, HookedEmbedder(hang))
    document = make_document()
    running = asyncio.create_task(store.store_page(make_page(document, cursor="1")))
    await waiting.wait()
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running

    assert await stored(app_engine, document) == [None]
    assert await store.load_position("runbooks", "samples") is None
    assert app_engine.pool.checkedout() == 0


async def test_a_title_is_embedded_on_one_line_without_hidden_text(
    app_engine: AsyncEngine,
) -> None:
    embedder = FakeEmbedder()
    hidden = "\U000e0041\ufe0f\U000e0101\u202e\x1b"
    title = f"Reset{hidden} >\n now"
    long_title = "word " * 100
    items = [
        make_document("a.md", title=title, text=f"# Do{hidden} it\n\nx"),
        make_document("b.md", title=long_title, text="x"),
        make_document("c.md", title="A > B", text="# A > B\n\nx"),
        make_document("d.md", title="\u202e", text="x"),
    ]

    await DatabasePageStore(app_engine, embedder).store_page(make_page(*items))

    first, second, third, fourth = (call[0] for call in embedder.document_calls)
    assert first.startswith("Reset \u203a now > Do it\n\n")
    assert len(second.split("\n")[0]) <= 200
    assert third.startswith("A \u203a B\n\n")
    assert fourth == "x"
    assert [item.document.title for item in await stored(app_engine, *items)] == [
        title,
        long_title,
        "A > B",
        "\u202e",
    ]


async def test_a_very_long_title_is_cut_and_cleaned_once(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    cleaned = []
    clean = page_store.clean_title

    def note(title: str) -> str:
        cleaned.append(len(title))
        return clean(title)

    monkeypatch.setattr(page_store, "clean_title", note)
    document = make_document(title="word " * 120_000)

    await DatabasePageStore(app_engine, FakeEmbedder()).store_page(make_page(document))

    assert cleaned == [page_store.LONGEST_TITLE_READ]
    assert (await stored(app_engine, document))[0].document == document


async def test_only_the_last_copy_in_a_page_is_embedded(app_engine: AsyncEngine) -> None:
    embedder = FakeEmbedder()
    last = make_document(title="last")

    await DatabasePageStore(app_engine, embedder).store_page(
        make_page(make_document(title="first"), last)
    )

    assert len(embedder.document_calls) == 1
    assert (await stored(app_engine, last))[0].document == last
