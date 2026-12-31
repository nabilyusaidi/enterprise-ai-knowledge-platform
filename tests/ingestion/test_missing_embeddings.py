"""How stored documents get their embeddings, and what happens when that fails."""

import asyncio
import logging
import threading
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import pytest
from fake_embedder import FakeEmbedder
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.connectors import MappedPage, StoredPage
from knowledge_platform.core import Document, SourceRef
from knowledge_platform.embedding import (
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
)
from knowledge_platform.embedding.settings import MAX_TIMEOUT_SECONDS
from knowledge_platform.ingestion import (
    DatabasePageStore,
    EmbeddingMaker,
    embedding_text,
    missing_embeddings,
    page_store,
)
from knowledge_platform.storage import (
    ChunkedDocument,
    FailedDocument,
    MissingCounts,
    count_missing_embeddings,
    list_failed_documents,
    load_documents,
)
from knowledge_platform.storage import missing_embeddings as stored_embeddings
from knowledge_platform.storage.documents import documents

pytestmark = pytest.mark.anyio

TEXT = "Intro.\n\n# Check\n\nLook at the logs.\n\n## Rules\n\n5710"
DOWN = TemporaryEmbeddingError("no answer")


class Clock:
    now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class PickyEmbedder(FakeEmbedder):
    """Fails for a call with the word "unlucky" in it, and answers every other one."""

    def __init__(self, fault: Exception) -> None:
        super().__init__()
        self.fault: Exception | None = fault

    async def _answer(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
        embeddings = await super()._answer(texts)
        if self.fault is not None and any("unlucky" in text for text in texts):
            raise self.fault
        return embeddings


class HookedEmbedder(FakeEmbedder):
    """Runs a step of the test while the embeddings are being made."""

    def __init__(self, step: Callable[[], Awaitable[None]]) -> None:
        super().__init__()
        self._step = step

    async def _answer(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
        embeddings = await super()._answer(texts)
        await self._step()
        return embeddings


def make_document(source_id: str = "a.md", **changes: Any) -> Document:  # noqa: ANN401
    values = {
        "ref": SourceRef(source="runbooks", instance="samples", source_id=source_id),
        "kind": "runbook",
        "title": "Failed logins",
        "updated_at": datetime(2026, 12, 27, tzinfo=UTC),
        "access_label": "soc",
        "text": TEXT,
    }
    return Document(**(values | changes))


async def store(
    engine: AsyncEngine,
    *items: Document,
    model: str = "fake-model@1",
    deleted: tuple[SourceRef, ...] = (),
    retry_failed: bool = False,
) -> StoredPage:
    page = MappedPage(
        source="runbooks",
        instance="samples",
        item_type=Document,
        items=items,
        deleted=deleted,
        expected=None,
        cursor=None,
    )
    return await DatabasePageStore(
        engine, embedding_model=model, retry_failed_embeddings=retry_failed
    ).store_page(page)


async def load(engine: AsyncEngine, item: Document) -> ChunkedDocument | None:
    async with engine.connect() as connection:
        return (await load_documents(connection, [item.ref])).get(item.ref)


async def count(engine: AsyncEngine) -> tuple[int, int]:
    """The chunks that wait, and the chunks that failed."""
    async with engine.connect() as connection:
        counts = await count_missing_embeddings(connection)
    assert isinstance(counts, MissingCounts)
    return counts.waiting, counts.failed


async def failed(engine: AsyncEngine) -> tuple[FailedDocument, ...]:
    async with engine.connect() as connection:
        return await list_failed_documents(connection, limit=10)


async def make_due(engine: AsyncEngine) -> None:
    """Skip the wait before the next try, and the time that a dead worker still holds."""
    async with engine.begin() as connection:
        await connection.execute(
            text("UPDATE documents SET embedding_due_at = now() WHERE embedding_due_at > now()")
        )


async def embed_all(maker: EmbeddingMaker) -> None:
    while await maker.embed_next_document():
        pass


async def test_a_document_is_stored_first_and_embedded_afterwards(app_engine: AsyncEngine) -> None:
    document, embedder = make_document(), FakeEmbedder()

    await store(app_engine, document)

    before = await load(app_engine, document)
    assert before.document == document
    assert [chunk.embedding for chunk in before.chunks] == [None] * 3
    assert await count(app_engine) == (3, 0)

    await embed_all(EmbeddingMaker(app_engine, embedder))

    after = await load(app_engine, document)
    assert {chunk.embedding_model for chunk in after.chunks} == {embedder.model_version}
    for chunk, sent in zip(after.chunks, embedder.document_calls[0], strict=True):
        ((*expected,),) = await FakeEmbedder().embed_documents([sent])
        assert chunk.embedding == pytest.approx(expected)
    assert await count(app_engine) == (0, 0)


async def test_changed_text_loses_every_old_embedding_at_once(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_document())
    await embed_all(EmbeddingMaker(app_engine, FakeEmbedder()))
    changed = make_document(text="# Check\n\nLook at the logs.\n\nNew.", access_label="admins")

    await store(app_engine, changed)

    found = await load(app_engine, changed)
    assert found.document == changed
    assert [(chunk.text, chunk.embedding) for chunk in found.chunks] == [(changed.text, None)]


@pytest.mark.parametrize("batch_size", [1, 32])
@pytest.mark.parametrize(
    "newer",
    [{"text": "Newer."}, {"title": "Other title"}, {"text": "Intro.\n\n# Check\n\nOther."}, None],
    ids=["text", "title", "first chunk the same", "removed"],
)
async def test_an_embedding_of_an_older_version_is_never_saved(
    app_engine: AsyncEngine, newer: dict[str, Any] | None, batch_size: int
) -> None:
    first = make_document()
    after = None if newer is None else make_document(**newer)
    await store(app_engine, first)

    async def change() -> None:
        if after is None:
            await store(app_engine, deleted=(first.ref,))
        else:
            await store(app_engine, after)

    embedder = HookedEmbedder(change)
    embedder.batch_size = batch_size
    assert await EmbeddingMaker(app_engine, embedder).embed_next_document()

    found = await load(app_engine, first)
    assert len(embedder.document_calls) == 1
    if after is None:
        assert found is None
        return
    assert found.document == after
    assert {chunk.embedding for chunk in found.chunks} == {None}

    correct = FakeEmbedder()
    await embed_all(EmbeddingMaker(app_engine, correct))

    found = await load(app_engine, after)
    ((*sent,),) = correct.document_calls
    for chunk, sent_text in zip(found.chunks, sent, strict=True):
        ((*expected,),) = await FakeEmbedder().embed_documents([sent_text])
        assert chunk.embedding == pytest.approx(expected)


async def test_a_new_access_label_during_the_call_keeps_the_embedding(
    app_engine: AsyncEngine,
) -> None:
    await store(app_engine, make_document())
    stricter = make_document(access_label="admins")

    async def change() -> None:
        await store(app_engine, stricter)

    await EmbeddingMaker(app_engine, HookedEmbedder(change)).embed_next_document()

    found = await load(app_engine, stricter)
    assert found.document == stricter
    assert None not in {chunk.embedding for chunk in found.chunks}


async def test_everything_is_embedded_after_an_hour_without_the_server(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    items = [make_document(f"{number}.md") for number in range(3)]
    await store(app_engine, *items)
    clock, embedder = Clock(), FakeEmbedder(error=DOWN)
    maker = EmbeddingMaker(app_engine, embedder, clock=clock)

    for _ in range(60):
        await embed_all(maker)
        clock.now += 60
    # No document was tried, so none has used up its tries.
    assert embedder.document_calls == []
    assert await count(app_engine) == (9, 0)
    embedder.error = None
    await embed_all(maker)

    assert await count(app_engine) == (0, 0)
    down, up, added = caplog.messages
    assert "TemporaryEmbeddingError: 'no answer'" in down
    assert up == "The embedding server works again"
    assert added == "Embeddings were added to 3 documents"


async def test_the_server_is_not_asked_all_the_time_during_an_outage(
    app_engine: AsyncEngine,
) -> None:
    await store(app_engine, make_document())
    clock, embedder = Clock(), FakeEmbedder(error=DOWN)
    maker = EmbeddingMaker(app_engine, embedder, clock=clock)

    for _ in range(5):
        await embed_all(maker)

    assert embedder.checks == 1
    clock.now += missing_embeddings.SERVER_WAIT_SECONDS
    await embed_all(maker)
    assert embedder.checks == 2


async def test_another_fault_during_an_outage_is_logged_too(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    await store(app_engine, make_document())
    clock, embedder = Clock(), FakeEmbedder(error=DOWN)
    maker = EmbeddingMaker(app_engine, embedder, clock=clock)

    wrong_model = EmbeddingError("the server runs another\nmodel")
    for error in (DOWN, DOWN, wrong_model, DOWN, wrong_model):
        embedder.error = error
        await embed_all(maker)
        clock.now += 60

    first, second = caplog.messages
    assert "no answer" in first
    assert "the server runs another\\nmodel" in second


async def test_a_document_that_always_fails_holds_up_no_other_one(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    bad = make_document("bad.md", text="An unlucky s3cret.")
    good = make_document("good.md")
    await store(app_engine, bad, good)
    embedder = PickyEmbedder(TemporaryEmbeddingError("status 500"))
    maker = EmbeddingMaker(app_engine, embedder)

    for _ in range(missing_embeddings.MAX_TRIES + 3):
        await embed_all(maker)
        await make_due(app_engine)
        later = make_document("later.md")
        await store(app_engine, later)

    for item in (good, later):
        assert None not in {chunk.embedding for chunk in (await load(app_engine, item)).chunks}
    assert (await load(app_engine, bad)).document == bad
    tried = [call for call in embedder.document_calls if "unlucky" in call[0]]
    assert len(tried) == missing_embeddings.MAX_TRIES
    assert await count(app_engine) == (0, 1)
    assert await failed(app_engine) == (FailedDocument(bad.ref, "TemporaryEmbeddingError"),)
    (line,) = [record.message for record in caplog.records if record.levelno == logging.ERROR]
    assert "'runbooks' 'samples' 'bad.md'" in line
    assert "s3cret" not in caplog.text


async def test_a_text_that_is_too_long_is_tried_once(app_engine: AsyncEngine) -> None:
    long = make_document(text="An unlucky long story.")
    await store(app_engine, long)
    embedder = PickyEmbedder(TextTooLongError("text 1 of 1"))
    maker = EmbeddingMaker(app_engine, embedder)

    await embed_all(maker)
    await make_due(app_engine)
    await embed_all(maker)

    assert len(embedder.document_calls) == 1
    assert (await load(app_engine, long)).document == long
    assert await failed(app_engine) == (FailedDocument(long.ref, "TextTooLongError"),)


async def test_a_fault_in_the_embedder_shows_no_text(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    await store(app_engine, make_document(text="unlucky"))

    await embed_all(EmbeddingMaker(app_engine, PickyEmbedder(ValueError("s3cret"))))

    assert "try 1 of 3. ValueError" in caplog.text
    assert "s3cret" not in caplog.text


async def test_only_a_reread_or_new_text_tries_a_failed_document_again(
    app_engine: AsyncEngine,
) -> None:
    bad = make_document(text="unlucky")
    embedder = PickyEmbedder(TextTooLongError("text 1 of 1"))
    maker = EmbeddingMaker(app_engine, embedder)
    await store(app_engine, bad)
    await embed_all(maker)

    # A source that always gives everything it has.
    await store(app_engine, bad)
    await store(app_engine, make_document(text="unlucky", access_label="admins"))
    await embed_all(maker)
    assert len(embedder.document_calls) == 1

    await store(app_engine, bad, retry_failed=True)
    assert await count(app_engine) == (1, 0)
    await embed_all(maker)
    assert len(embedder.document_calls) == 2
    assert await count(app_engine) == (0, 1)

    await store(app_engine, make_document(text="fine"))
    await embed_all(maker)
    assert await count(app_engine) == (0, 0)
    assert await failed(app_engine) == ()


async def test_a_reread_with_the_same_model_embeds_nothing(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_document())
    embedder = FakeEmbedder()
    maker = EmbeddingMaker(app_engine, embedder)
    await embed_all(maker)

    result = await store(app_engine, make_document(), retry_failed=True)
    await embed_all(maker)

    assert result.changed == 0
    assert len(embedder.document_calls) == 1


async def test_another_model_removes_the_old_embeddings_and_keeps_the_text(
    app_engine: AsyncEngine,
) -> None:
    document = make_document()
    await store(app_engine, document)
    await embed_all(EmbeddingMaker(app_engine, FakeEmbedder()))

    # A new date at the same time counts as one change.
    newer = make_document(updated_at=datetime(2026, 12, 28, tzinfo=UTC))
    result = await store(app_engine, newer, model="fake-model@2")

    found = await load(app_engine, document)
    assert result.changed == 1
    assert found.document == newer
    assert [chunk.embedding for chunk in found.chunks] == [None] * 3
    assert await count(app_engine) == (3, 0)


async def test_a_model_with_another_size_makes_no_call(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    await store(app_engine, make_document())
    embedder = FakeEmbedder(dimensions=8)

    await embed_all(EmbeddingMaker(app_engine, embedder))

    assert (embedder.document_calls, embedder.checks) == ([], 0)
    assert "8 numbers" in caplog.text
    assert await count(app_engine) == (3, 0)


async def test_a_slow_answer_counts_as_a_failure(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(missing_embeddings, "EXTRA_SECONDS", 0.05)
    await store(app_engine, make_document())

    async def hang() -> None:
        await asyncio.sleep(30)

    embedder = HookedEmbedder(hang)
    embedder.timeout_seconds = 0
    async with asyncio.timeout(5):
        await embed_all(EmbeddingMaker(app_engine, embedder))

    assert "too long to answer" in caplog.text


async def test_each_batch_is_saved_so_a_later_try_does_only_the_rest(
    app_engine: AsyncEngine,
) -> None:
    document = make_document(text="# A\n\nx\n\n# B\n\nx\n\n# C\n\nunlucky")
    await store(app_engine, document)
    embedder = PickyEmbedder(DOWN)
    embedder.batch_size = 1
    maker = EmbeddingMaker(app_engine, embedder)
    await embed_all(maker)
    assert await count(app_engine) == (1, 0)

    embedder.fault = None
    embedder.document_calls.clear()
    await make_due(app_engine)
    await embed_all(maker)

    assert len(embedder.document_calls) == 1
    assert await count(app_engine) == (0, 0)
    async with app_engine.connect() as connection:
        state = await connection.execute(
            select(
                documents.c.embedding_due_at,
                documents.c.embedding_tries,
                documents.c.embedding_error,
            )
        )
        assert [tuple(row) for row in state] == [(None, 0, None)]


async def test_a_stop_between_two_calls_keeps_what_was_made(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_document())
    embedder = FakeEmbedder()
    embedder.batch_size = 1
    maker = EmbeddingMaker(
        app_engine, embedder, should_stop=lambda: len(embedder.document_calls) >= 2
    )

    assert not await maker.embed_next_document()
    assert await count(app_engine) == (1, 0)

    # The next start needs no wait.
    await embed_all(EmbeddingMaker(app_engine, embedder))
    assert len(embedder.document_calls) == 3
    assert await count(app_engine) == (0, 0)


async def test_a_worker_that_died_gives_its_document_back_after_its_claim(
    app_engine: AsyncEngine,
) -> None:
    await store(app_engine, make_document())
    waiting = asyncio.Event()

    async def hang() -> None:
        waiting.set()
        await asyncio.sleep(30)

    running = asyncio.create_task(
        EmbeddingMaker(app_engine, HookedEmbedder(hang)).embed_next_document()
    )
    async with asyncio.timeout(20):
        await waiting.wait()
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    assert app_engine.pool.checkedout() == 0
    other = EmbeddingMaker(app_engine, FakeEmbedder())
    assert not await other.embed_next_document()

    await make_due(app_engine)
    await embed_all(other)

    assert await count(app_engine) == (0, 0)


async def test_two_workers_never_take_the_same_document(app_engine: AsyncEngine) -> None:
    items = [make_document(f"{number}.md", text=f"Text {number}.") for number in range(6)]
    await store(app_engine, *items)
    embedders = FakeEmbedder(), FakeEmbedder()

    async with asyncio.timeout(20):
        await asyncio.gather(
            *(embed_all(EmbeddingMaker(app_engine, embedder)) for embedder in embedders)
        )

    calls = [call for embedder in embedders for call in embedder.document_calls]
    assert len(calls) == len(set(calls)) == len(items)
    assert await count(app_engine) == (0, 0)


async def test_no_connection_is_held_while_waiting_for_embeddings(app_engine: AsyncEngine) -> None:
    in_use = []

    async def look() -> None:
        in_use.append(app_engine.pool.checkedout())

    await store(app_engine, make_document())
    await EmbeddingMaker(app_engine, HookedEmbedder(look)).embed_next_document()

    assert in_use == [0]


async def test_embeddings_and_pages_written_at_once_do_not_block_each_other(
    app_engine: AsyncEngine,
) -> None:
    items = [make_document(f"{number}.md") for number in range(8)]
    await store(app_engine, *items)

    async def rewrite() -> None:
        for turn in range(5):
            changed = [item.model_copy(update={"title": f"Title {turn}"}) for item in items]
            await store(app_engine, *reversed(changed))

    async with asyncio.timeout(30):
        await asyncio.gather(rewrite(), embed_all(EmbeddingMaker(app_engine, FakeEmbedder())))
    await make_due(app_engine)
    await embed_all(EmbeddingMaker(app_engine, FakeEmbedder()))

    assert await count(app_engine) == (0, 0)
    ((expected,),) = [await FakeEmbedder().embed_documents(["Title 4\n\nIntro."])]
    found = await load(app_engine, items[0])
    assert found.chunks[0].embedding == pytest.approx(expected)


class WeakEmbedder(FakeEmbedder):
    """Answers a short text, and has too little memory for a full batch."""

    async def embed_documents(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        if sum(map(len, texts)) > 10_000:
            raise TemporaryEmbeddingError("status 424")
        return await super().embed_documents(texts)


async def test_a_server_that_fails_full_batches_costs_no_document_a_try(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    large = "\n\n".join(f"# Part {number}\n\n" + "word " * 200 for number in range(20))
    items = [make_document(f"{number}.md", text=large) for number in range(3)]
    await store(app_engine, *items)
    clock, embedder = Clock(), WeakEmbedder()
    maker = EmbeddingMaker(app_engine, embedder, clock=clock)

    for _ in range(10):
        await embed_all(maker)
        await make_due(app_engine)
        clock.now += 60

    assert len(await embedder.embed_documents(["short"])) == 1
    async with app_engine.connect() as connection:
        assert set(await connection.scalars(select(documents.c.embedding_tries))) == {0}
    assert await count(app_engine) == (60, 0)
    (line,) = caplog.messages
    assert "EMBEDDINGS_BATCH_SIZE" in line

    embedder.batch_size = 4
    await embed_all(maker)
    assert await count(app_engine) == (0, 0)


def test_the_check_is_as_large_as_a_normal_batch_can_be() -> None:
    texts = embedding_text.texts_for_check(32)
    title = embedding_text.title_to_embed("t" * 5000)
    largest = embedding_text.text_to_embed(title, "s" * 200, "x" * 1500)

    assert len(set(texts)) == 32
    assert {len(text) for text in texts} == {embedding_text.LARGEST_TEXT}
    assert len(largest) <= embedding_text.LARGEST_TEXT


def test_a_check_and_a_call_fit_in_the_time_of_a_claim() -> None:
    longest_call = MAX_TIMEOUT_SECONDS + missing_embeddings.EXTRA_SECONDS
    # Half a minute is left for the database.
    assert 2 * longest_call + 30 <= missing_embeddings.CLAIM_TIME.total_seconds()


async def test_a_save_that_always_fails_is_not_tried_without_end(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    bad, good = make_document("bad.md"), make_document("good.md")
    await store(app_engine, bad, good)
    save = missing_embeddings.save_embeddings
    saves = []

    async def refuse(connection: Any, document: Any, *arguments: Any, **options: Any) -> bool:  # noqa: ANN401
        if document.ref == bad.ref:
            saves.append(document)
            # A statement that the server ends because it takes too long.
            await connection.execute(text("SET LOCAL statement_timeout = 1"))
            await connection.execute(text("SELECT pg_sleep(5)"))
        return await save(connection, document, *arguments, **options)

    monkeypatch.setattr(missing_embeddings, "save_embeddings", refuse)
    maker = EmbeddingMaker(app_engine, FakeEmbedder())
    for _ in range(missing_embeddings.MAX_TRIES + 2):
        await embed_all(maker)
        await make_due(app_engine)

    assert len(saves) == missing_embeddings.MAX_TRIES
    assert await count(app_engine) == (0, 3)
    assert await failed(app_engine) == (FailedDocument(bad.ref, "OperationalError"),)
    assert "OperationalError (SQLSTATE 57014)" in caplog.text


async def test_an_outage_of_the_database_costs_no_document_a_try(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    await store(app_engine, make_document())
    save = missing_embeddings.save_embeddings

    async def lose_connection(connection: Any, *arguments: Any, **options: Any) -> bool:  # noqa: ANN401
        # The next transaction works again, so only the kind of error can tell.
        await connection.execute(text("SELECT pg_terminate_backend(pg_backend_pid())"))
        return await save(connection, *arguments, **options)

    monkeypatch.setattr(missing_embeddings, "save_embeddings", lose_connection)
    maker = EmbeddingMaker(app_engine, FakeEmbedder())
    for _ in range(missing_embeddings.MAX_TRIES + 1):
        with pytest.raises(OperationalError):
            await maker.embed_next_document()
        await make_due(app_engine)

    async with app_engine.connect() as connection:
        assert await connection.scalar(select(documents.c.embedding_tries)) == 0
    monkeypatch.undo()
    await embed_all(maker)
    assert await count(app_engine) == (0, 0)


async def test_an_error_while_noting_a_failure_does_not_carry_the_first_error(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    await store(app_engine, make_document(text="unlucky"))

    async def fail(*_: object, **__: object) -> bool:
        raise RuntimeError("noting failed")

    monkeypatch.setattr(missing_embeddings, "note_embedding_failure", fail)
    maker = EmbeddingMaker(app_engine, PickyEmbedder(ValueError("s3cret")))
    with pytest.raises(RuntimeError, match="noting failed") as caught:
        await maker.embed_next_document()

    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None


async def test_every_saved_batch_renews_the_claim(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_document())
    other_embedder = FakeEmbedder()
    other = EmbeddingMaker(app_engine, other_embedder)
    others_found = []

    async def step() -> None:
        if len(embedder.document_calls) > 1:
            others_found.append(await other.embed_next_document())
        # The time of the claim runs out during this call.
        async with app_engine.begin() as connection:
            await connection.execute(text("UPDATE documents SET embedding_due_at = now()"))

    embedder = HookedEmbedder(step)
    embedder.batch_size = 1
    await EmbeddingMaker(app_engine, embedder).embed_next_document()

    assert others_found == [False, False]
    assert other_embedder.document_calls == []
    assert await count(app_engine) == (0, 0)


async def test_a_page_waits_for_a_reader_that_already_compared_its_documents(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    await store(app_engine, make_document())
    compared, go_on = asyncio.Event(), asyncio.Event()
    compare = page_store.compare_documents

    async def compare_and_pause(*arguments: Any, **options: Any) -> Any:  # noqa: ANN401
        result = await compare(*arguments, **options)
        if not compared.is_set():
            compared.set()
            await go_on.wait()
        return result

    monkeypatch.setattr(page_store, "compare_documents", compare_and_pause)
    newest = make_document(text="Newest.", access_label="admins")
    async with asyncio.timeout(20):
        first = asyncio.create_task(store(app_engine, make_document(access_label="staff")))
        await compared.wait()
        second = asyncio.create_task(store(app_engine, newest))
        done, _ = await asyncio.wait([second], timeout=0.5)
        go_on.set()
        await asyncio.gather(first, second)

    found = await load(app_engine, newest)
    assert found.document == newest
    assert [chunk.text for chunk in found.chunks] == ["Newest."]
    assert not done


async def test_a_document_cannot_change_while_its_embeddings_are_written(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    await store(app_engine, make_document())
    checked, go_on = threading.Event(), threading.Event()
    write_out = stored_embeddings.embedding_to_text

    def pause(values: Any) -> str:  # noqa: ANN401
        # In a thread of its own, after the check and before the update.
        checked.set()
        assert go_on.wait(20)
        return write_out(values)

    monkeypatch.setattr(stored_embeddings, "embedding_to_text", pause)
    newer = make_document(title="Other title")
    async with asyncio.timeout(20):
        saving = asyncio.create_task(
            EmbeddingMaker(app_engine, FakeEmbedder()).embed_next_document()
        )
        assert await asyncio.to_thread(checked.wait, 10)
        changing = asyncio.create_task(store(app_engine, newer))
        done, _ = await asyncio.wait([changing], timeout=0.5)
        go_on.set()
        await asyncio.gather(saving, changing)

    found = await load(app_engine, newer)
    assert found.document == newer
    assert [chunk.embedding for chunk in found.chunks] == [None] * 3
    assert not done
