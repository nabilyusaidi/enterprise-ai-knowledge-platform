from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from app_rights import app_rights
from lock_order import FIRST, SECOND, locks_the_first_row_first
from pydantic import ValidationError
from sqlalchemy import event, insert, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from wazuh_samples import RUNBOOK_DOCUMENTS

from knowledge_platform.core import Document, SourceRef
from knowledge_platform.storage import (
    EMBEDDING_SIZE,
    Chunk,
    ChunkedDocument,
    claim_waiting_document,
    delete_documents,
    delete_missing_documents,
    list_failed_documents,
    load_documents,
    store_documents,
)
from knowledge_platform.storage.documents import chunks, documents

pytestmark = pytest.mark.anyio

EMBEDDING = (0.1, -2.5, 1e-30) + (0.0,) * (EMBEDDING_SIZE - 3)

ROW_VERSIONS = text(
    """
    SELECT 'document', id, 0, xmin::text FROM documents
    UNION ALL SELECT 'chunk', document_id, passage, xmin::text FROM chunks
    ORDER BY 1, 2, 3
    """
)


def make_chunk(passage: int = 0, **changes: Any) -> Chunk:  # noqa: ANN401
    values = {"passage": passage, "text": f"Passage {passage}", "splitting_version": "1"}
    return Chunk(**(values | changes))


def make_document(
    source_id: str = "a.md",
    parts: tuple[Chunk, ...] = (make_chunk(0), make_chunk(1)),
    **changes: Any,  # noqa: ANN401
) -> ChunkedDocument:
    values = {
        "ref": SourceRef(source="runbooks", instance="samples", source_id=source_id),
        "kind": "runbook",
        "title": "Failed logins",
        "updated_at": datetime(2026, 12, 27, tzinfo=UTC),
        "access_label": "soc",
        "text": "# Failed logins",
        "metadata": {"rules": ("5710",)},
    }
    return ChunkedDocument(document=Document(**(values | changes)), chunks=parts)


async def store(engine: AsyncEngine, *items: ChunkedDocument) -> int:
    async with engine.begin() as connection:
        return await store_documents(connection, items)


async def stored(engine: AsyncEngine, *items: ChunkedDocument) -> list[ChunkedDocument | None]:
    async with engine.connect() as connection:
        found = await load_documents(connection, [item.document.ref for item in items])
    return [found.get(item.document.ref) for item in items]


async def row_versions(engine: AsyncEngine) -> list[tuple]:
    """Return a value per row that changes whenever the row is written."""
    async with engine.connect() as connection:
        return [tuple(row) for row in await connection.execute(ROW_VERSIONS)]


async def test_every_runbook_comes_back_unchanged(app_engine: AsyncEngine) -> None:
    items = [
        ChunkedDocument(
            document=runbook,
            chunks=tuple(
                make_chunk(number, text=part)
                for number, part in enumerate(runbook.text.split("\n\n"))
            ),
        )
        for runbook in RUNBOOK_DOCUMENTS
    ]
    assert len(items) == 8

    assert await store(app_engine, *items) == 8

    assert await stored(app_engine, *items) == items


async def test_a_chunk_comes_back_with_its_section_and_embedding(app_engine: AsyncEngine) -> None:
    item = make_document(
        parts=(
            make_chunk(0, section="A > B", embedding=EMBEDDING, embedding_model="model-a"),
            make_chunk(1, embedding=EMBEDDING, embedding_model="model-b"),
            make_chunk(2),
        )
    )

    await store(app_engine, item)

    assert await stored(app_engine, item) == [item]


async def test_the_statement_does_not_hold_the_embeddings(app_engine: AsyncEngine) -> None:
    held = []

    def note(_connection: object, statement: Any, *_: object) -> None:  # noqa: ANN401
        if getattr(statement, "table", None) is chunks and statement.is_insert:
            held.append(statement.compile(dialect=app_engine.dialect).params["embeddings"])

    event.listen(app_engine.sync_engine, "before_execute", note)
    await store(
        app_engine,
        make_document(parts=(make_chunk(embedding=EMBEDDING, embedding_model="model-a"),)),
    )

    # SQLAlchemy keeps statements for a while, and a page can have 50,000 embeddings.
    assert held == [None]


async def test_storing_the_same_document_again_writes_nothing(app_engine: AsyncEngine) -> None:
    item = make_document(parts=(make_chunk(embedding=EMBEDDING, embedding_model="model-a"),))
    await store(app_engine, item)
    before = await row_versions(app_engine)

    assert await store(app_engine, item) == 0

    assert await row_versions(app_engine) == before
    assert len(before) == 2


@pytest.mark.parametrize(
    "changed",
    [
        make_document(kind="article"),
        make_document(title="other"),
        make_document(text="other"),
        make_document(access_label="admins"),
        make_document(metadata={}),
        make_document(updated_at=datetime(2026, 12, 28, tzinfo=UTC)),
        make_document(parts=(make_chunk(0),)),
        make_document(parts=(make_chunk(0), make_chunk(1, text="other"))),
        make_document(parts=(make_chunk(0), make_chunk(1, splitting_version="2"))),
        make_document(
            parts=(make_chunk(0), make_chunk(1, embedding=EMBEDDING, embedding_model="model-a"))
        ),
        make_document(parts=(make_chunk(0), make_chunk(1, section="Check"))),
    ],
    ids=range(11),
)
async def test_a_changed_document_replaces_the_old_one_with_its_chunks(
    app_engine: AsyncEngine, changed: ChunkedDocument
) -> None:
    other = make_document("other.md")
    await store(app_engine, make_document(), other)

    assert await store(app_engine, changed, other) == 1

    assert await stored(app_engine, changed, other) == [changed, other]


async def test_a_new_date_alone_keeps_the_content_hash(app_engine: AsyncEngine) -> None:
    hashes = []
    for day in (27, 28):
        await store(app_engine, make_document(updated_at=datetime(2026, 12, day, tzinfo=UTC)))
        async with app_engine.connect() as connection:
            hashes.append(
                await connection.scalar(
                    documents.select().with_only_columns(documents.c.content_hash)
                )
            )

    assert hashes[0] == hashes[1]


async def test_the_last_copy_in_a_batch_counts(app_engine: AsyncEngine) -> None:
    last = make_document(title="last", parts=(make_chunk(5),))

    assert await store(app_engine, make_document(title="first"), last) == 1

    assert await stored(app_engine, last) == [last]


async def test_deleting_a_document_deletes_its_chunks(app_engine: AsyncEngine) -> None:
    gone, kept = make_document("gone.md"), make_document("kept.md")
    await store(app_engine, gone, kept)

    async with app_engine.begin() as connection:
        assert await delete_documents(connection, [gone.document.ref]) == 1

    assert await stored(app_engine, gone, kept) == [None, kept]
    assert len(await row_versions(app_engine)) == 3


async def test_a_failure_in_a_chunk_stores_nothing(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_document(title="old"))
    broken = make_chunk(1)
    object.__setattr__(broken, "embedding_model", "model without an embedding")
    item = make_document(title="new")
    object.__setattr__(item, "chunks", (make_chunk(0), broken))

    with pytest.raises(IntegrityError):
        await store(app_engine, make_document("other.md"), item)

    assert await stored(app_engine, make_document("other.md"), make_document()) == [
        None,
        make_document(title="old"),
    ]


async def test_an_empty_batch_does_nothing(app_engine: AsyncEngine) -> None:
    async with app_engine.begin() as connection:
        assert await store_documents(connection, []) == 0
        assert await load_documents(connection, []) == {}
        assert await delete_documents(connection, []) == 0


@pytest.mark.parametrize("label", [None, "Not A Label"])
async def test_the_database_refuses_a_bad_access_label(
    app_engine: AsyncEngine, label: str | None
) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError, match="access_label"):
            await connection.execute(
                insert(documents).values(
                    source="runbooks",
                    instance="samples",
                    source_id="a.md",
                    kind="runbook",
                    title="title",
                    access_label=label,
                    updated_at=datetime(2026, 12, 27, tzinfo=UTC),
                    text="text",
                    metadata={},
                    content_hash=b"",
                    chunks_hash=b"",
                )
            )


@pytest.mark.parametrize("table", ["documents", "chunks"])
async def test_the_app_account_cannot_empty_a_table(app_engine: AsyncEngine, table: str) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(DBAPIError, match=f"permission denied for table {table}"):
            await connection.execute(text(f"TRUNCATE {table}"))


async def test_the_app_account_has_only_the_rights_it_needs(owner_engine: AsyncEngine) -> None:
    changeable = (
        "kind",
        "title",
        "access_label",
        "updated_at",
        "text",
        "metadata",
        "content_hash",
        "chunks_hash",
        "embedding_due_at",
        "embedding_tries",
        "embedding_error",
    )

    async with owner_engine.connect() as connection:
        assert await app_rights(connection, "documents") == {"SELECT", "INSERT", "DELETE"} | {
            f"UPDATE ({name})" for name in changeable
        }
        assert await app_rights(connection, "chunks") == {
            "SELECT",
            "INSERT",
            "DELETE",
            # The text of a chunk never changes.
            "UPDATE (embedding)",
            "UPDATE (embedding_model)",
        }


async def test_the_text_of_a_document_is_read_once(app_engine: AsyncEngine) -> None:
    item = make_document(parts=tuple(make_chunk(number) for number in range(50)))
    await store(app_engine, item)
    row_counts = []

    def count_rows(_connection: object, cursor: Any, *_: object) -> None:  # noqa: ANN401
        row_counts.append(cursor.rowcount)

    event.listen(app_engine.sync_engine, "after_cursor_execute", count_rows)

    assert await stored(app_engine, item) == [item]
    assert row_counts == [1]


async def test_stores_more_documents_than_a_statement_has_parameters(
    app_engine: AsyncEngine,
) -> None:
    items = [make_document(str(number), parts=(make_chunk(),)) for number in range(66_000)]

    assert await store(app_engine, *items) == len(items)
    async with app_engine.begin() as connection:
        removed = await delete_documents(connection, [item.document.ref for item in items])

    assert removed == len(items)


@pytest.mark.parametrize("action", ["store", "delete"])
async def test_rows_are_locked_in_the_same_order_every_time(
    app_engine: AsyncEngine, action: str
) -> None:
    # Stored and named in the wrong order. Two batches that lock the same rows in different
    # orders would block each other for ever.
    items = [make_document(SECOND), make_document(FIRST)]
    for item in items:
        await store(app_engine, item)

    async def run(connection: AsyncConnection) -> None:
        if action == "store":
            await store_documents(connection, items)
        else:
            await delete_documents(connection, [item.document.ref for item in items])

    assert await locks_the_first_row_first(app_engine, documents, run)


async def test_a_failure_between_the_steps_keeps_the_old_document(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = make_document(title="old")
    await store(app_engine, old)

    async def fail(*_: object) -> None:
        raise RuntimeError("stopped halfway")

    monkeypatch.setattr("knowledge_platform.storage.documents._add_chunks", fail)
    async with app_engine.begin() as connection:
        with pytest.raises(RuntimeError, match="stopped halfway"):
            await store_documents(connection, [make_document(title="new")])

    assert await stored(app_engine, old) == [old]


async def test_the_database_refuses_an_embedding_of_another_size(app_engine: AsyncEngine) -> None:
    await store(app_engine, make_document())

    async with app_engine.connect() as connection:
        with pytest.raises(DBAPIError, match="SQLSTATE 22000"):
            await connection.execute(
                text(
                    "INSERT INTO chunks (document_id, passage, text, embedding, embedding_model,"
                    " splitting_version) SELECT id, 9, 'x', '[1,2]', 'm', '1' FROM documents"
                )
            )


async def test_a_chunk_needs_its_document(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError):
            await connection.execute(
                insert(chunks).values(document_id=1, passage=0, text="x", splitting_version="1")
            )


@pytest.mark.parametrize(
    "changes",
    [
        {"embedding": EMBEDDING},
        {"embedding_model": "model-a"},
        {"embedding": (), "embedding_model": "model-a"},
        {"embedding": EMBEDDING[1:], "embedding_model": "model-a"},
        {"embedding": (*EMBEDDING, 0.0), "embedding_model": "model-a"},
        {"embedding": (float("nan"), *EMBEDDING[1:]), "embedding_model": "model-a"},
        {"embedding": (1e300, *EMBEDDING[1:]), "embedding_model": "model-a"},
        {"section": " "},
        {"passage": -1},
        {"text": " "},
        {"splitting_version": ""},
    ],
    ids=(
        *("no model", "no embedding", "empty", "too short", "too long", "nan", "too large"),
        *("blank section", "negative passage", "blank text", "no splitting version"),
    ),
)
def test_refuses_a_chunk_that_cannot_be_right(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_chunk(**changes)


@pytest.mark.parametrize("parts", [(), (make_chunk(1), make_chunk(0)), (make_chunk(0),) * 2])
def test_refuses_chunks_that_are_missing_or_out_of_order(parts: tuple[Chunk, ...]) -> None:
    with pytest.raises(ValidationError):
        make_document(parts=parts)


async def test_deletes_the_documents_that_are_missing_from_the_list(
    app_engine: AsyncEngine,
) -> None:
    kept, gone = make_document("a.md"), make_document("b.md")
    other = make_document(ref=SourceRef(source="runbooks", instance="office", source_id="b.md"))
    await store(app_engine, kept, gone, other)

    async with app_engine.begin() as connection:
        removed = await delete_missing_documents(connection, "runbooks", "samples", {"a.md"})

    assert removed == 1
    assert await stored(app_engine, kept, gone, other) == [kept, None, other]
    # Two passages for each document that is left.
    assert len(await row_versions(app_engine)) == 2 * (1 + 2)


@pytest.mark.parametrize("state", [(1, None), (0, "TextTooLongError")])
async def test_a_failure_has_both_a_try_and_an_error(
    app_engine: AsyncEngine, state: tuple[int, str | None]
) -> None:
    await store(app_engine, make_document())
    tries, error = state

    with pytest.raises(IntegrityError, match="embedding_failure"):
        async with app_engine.begin() as connection:
            await connection.execute(
                documents.update().values(embedding_tries=tries, embedding_error=error)
            )


@pytest.mark.parametrize("step", ["claim", "list"])
async def test_the_text_of_a_document_is_not_read_for_its_embeddings(
    app_engine: AsyncEngine, step: str
) -> None:
    await store(app_engine, make_document())
    statements = []
    event.listen(
        app_engine.sync_engine,
        "before_cursor_execute",
        lambda _connection, _cursor, statement, *_: statements.append(statement),
    )

    async with app_engine.begin() as connection:
        if step == "claim":
            assert await claim_waiting_document(connection, claim_time=timedelta(minutes=1))
        else:
            await list_failed_documents(connection, limit=1)

    assert statements
    assert not [found for found in statements if "documents.text" in found]
    assert not [found for found in statements if "documents.metadata" in found]
