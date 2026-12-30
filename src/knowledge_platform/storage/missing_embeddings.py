"""The documents that wait for embeddings: claim one, save its embeddings, or note a failure.

The state is kept in the document itself, so it cannot disagree with what is stored. Every function
runs in the caller's transaction. Commit a claim before making the embeddings.
"""

import asyncio
from array import array
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    ColumnElement,
    Integer,
    Text,
    and_,
    bindparam,
    case,
    cast,
    func,
    null,
    select,
    update,
)
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import SourceRef
from knowledge_platform.storage.content import (
    database_time,
    has_row_id,
    lock_rows,
    matches_ref,
    values_table,
)
from knowledge_platform.storage.documents import chunks, documents, embedding_to_text, ref_of


@dataclass(frozen=True)
class WaitingChunk:
    passage: int
    section: str | None
    text: str


@dataclass(frozen=True)
class WaitingDocument:
    """A document whose missing embeddings this worker may make until its claim ends.

    `chunks` holds only the chunks without an embedding. `tries` counts the earlier failures.
    `chunks_hash` stays the same only while the chunks have the same text.
    """

    document_id: int
    ref: SourceRef
    title: str
    chunks_hash: bytes
    tries: int
    chunks: tuple[WaitingChunk, ...]


@dataclass(frozen=True)
class FailedDocument:
    """A document whose embeddings failed for good. `error` is a name, never a message."""

    ref: SourceRef
    error: str


@dataclass(frozen=True)
class MissingCounts:
    """How many chunks have no embedding: those that wait for one, and those that failed."""

    waiting: int
    failed: int


async def claim_waiting_document(
    connection: AsyncConnection, *, claim_time: timedelta
) -> WaitingDocument | None:
    """Take the document that has been due the longest, or None when none is due.

    After `claim_time` another worker may take it. Saving an embedding starts that time again.
    """
    # SKIP LOCKED passes over a document that another worker is claiming at this moment.
    due = (
        select(documents.c.id)
        .where(documents.c.embedding_due_at <= database_time())
        .order_by(documents.c.embedding_due_at, documents.c.id)
        .limit(1)
        .with_for_update(skip_locked=True)
        .scalar_subquery()
    )
    row = (
        await connection.execute(
            update(documents)
            .where(documents.c.id == due)
            .values(embedding_due_at=database_time() + claim_time)
            # The text of the whole document can be large, and the chunks hold it already.
            .returning(
                *(
                    documents.c[name]
                    for name in (
                        "id",
                        "source",
                        "instance",
                        "source_id",
                        "title",
                        "chunks_hash",
                        "embedding_tries",
                    )
                )
            )
        )
    ).one_or_none()
    if row is None:
        return None
    missing = await connection.execute(
        select(chunks.c.passage, chunks.c.section, chunks.c.text)
        .where(chunks.c.document_id == row.id, chunks.c.embedding.is_(None))
        .order_by(chunks.c.passage)
    )
    return WaitingDocument(
        document_id=row.id,
        ref=ref_of(row),
        title=row.title,
        chunks_hash=row.chunks_hash,
        tries=row.embedding_tries,
        chunks=tuple(WaitingChunk(part.passage, part.section, part.text) for part in missing),
    )


async def save_embeddings(
    connection: AsyncConnection,
    document: WaitingDocument,
    embeddings: Sequence[tuple[int, Sequence[float]]],
    *,
    embedding_model: str,
    claim_time: timedelta,
) -> bool:
    """Save embeddings, each with the number of its passage, and keep the claim.

    Returns False, and saves nothing, when the document was removed or has another title or text by
    now. The document stops waiting when none of its embeddings is missing any more.
    """
    # Held until the end, so the text cannot change between this check and the writing.
    held = select(documents.c.id).where(_is_unchanged(document)).with_for_update()
    if await connection.scalar(held) is None:
        return False
    if embeddings:
        rows = values_table(
            "new",
            {
                "passage": (Integer(), [passage for passage, _ in embeddings]),
                "embedding": (Text(), bindparam("embeddings")),
            },
        )
        values = await asyncio.to_thread(
            lambda: [embedding_to_text(array("f", numbers)) for _, numbers in embeddings]
        )
        await connection.execute(
            update(chunks)
            .where(
                chunks.c.document_id == document.document_id,
                chunks.c.passage == rows.c.passage,
                chunks.c.embedding.is_(None),
            )
            .values(embedding=cast(rows.c.embedding, Vector), embedding_model=embedding_model),
            # Not in the statement itself, which stays in memory for a while.
            {"embeddings": values},
        )
    is_missing = (
        select(1)
        .where(chunks.c.document_id == document.document_id, chunks.c.embedding.is_(None))
        .exists()
    )
    await connection.execute(
        update(documents)
        .where(documents.c.id == document.document_id)
        .values(
            embedding_due_at=case((is_missing, database_time() + claim_time)),
            embedding_tries=case((is_missing, documents.c.embedding_tries), else_=0),
            embedding_error=case((is_missing, documents.c.embedding_error)),
        )
    )
    return True


async def release_waiting_document(connection: AsyncConnection, document: WaitingDocument) -> None:
    """Let any worker take the document again at once. It does not count as a failure."""
    await connection.execute(
        update(documents)
        .where(_is_unchanged(document), documents.c.embedding_due_at.is_not(None))
        .values(embedding_due_at=database_time())
    )


async def note_embedding_failure(
    connection: AsyncConnection,
    document: WaitingDocument,
    *,
    error: str,
    retry_after: timedelta | None,
) -> bool:
    """Count a failure, and try again after the wait. Without a wait it failed for good.

    `error` is a name such as "TextTooLongError", never a message. Returns False when the document
    was removed or changed meanwhile: the failure says nothing about the new version.
    """
    result = await connection.execute(
        update(documents)
        .where(_is_unchanged(document), documents.c.embedding_due_at.is_not(None))
        .values(
            embedding_due_at=null() if retry_after is None else database_time() + retry_after,
            embedding_tries=documents.c.embedding_tries + 1,
            embedding_error=error,
        )
    )
    return result.rowcount == 1


async def remove_embeddings(
    connection: AsyncConnection, refs: Iterable[SourceRef]
) -> set[SourceRef]:
    """Remove all embeddings of these documents, which then wait for new ones.

    For embeddings of another model, which cannot be compared with those of the current one.
    Returns the documents that are stored.
    """
    row_ids = await lock_rows(connection, documents, refs)
    await connection.execute(
        update(chunks)
        .where(has_row_id(chunks.c.document_id, row_ids), chunks.c.embedding.is_not(None))
        .values(embedding=None, embedding_model=None)
    )
    result = await connection.execute(
        update(documents)
        .where(has_row_id(documents.c.id, row_ids))
        .values(_waiting_again())
        .returning(documents.c.source, documents.c.instance, documents.c.source_id)
    )
    return set(map(ref_of, result))


async def retry_failed_embeddings(connection: AsyncConnection, refs: Iterable[SourceRef]) -> None:
    """Let the documents among these that failed for good wait for their embeddings again."""
    await connection.execute(
        update(documents)
        .where(
            matches_ref(documents, refs),
            documents.c.embedding_due_at.is_(None),
            documents.c.embedding_error.is_not(None),
        )
        .values(_waiting_again())
    )


async def count_missing_embeddings(connection: AsyncConnection) -> MissingCounts:
    has_failed = documents.c.embedding_due_at.is_(None)
    row = (
        await connection.execute(
            select(
                func.count().filter(~has_failed).label("waiting"),
                func.count().filter(has_failed).label("failed"),
            )
            .select_from(chunks.join(documents))
            .where(chunks.c.embedding.is_(None))
        )
    ).one()
    return MissingCounts(waiting=row.waiting, failed=row.failed)


async def list_failed_documents(
    connection: AsyncConnection, *, limit: int
) -> tuple[FailedDocument, ...]:
    """Return at most `limit` documents whose embeddings failed for good, the oldest first."""
    rows = await connection.execute(
        select(
            documents.c.source,
            documents.c.instance,
            documents.c.source_id,
            documents.c.embedding_error,
        )
        .where(documents.c.embedding_due_at.is_(None), documents.c.embedding_error.is_not(None))
        .order_by(documents.c.id)
        .limit(limit)
    )
    return tuple(FailedDocument(ref_of(row), row.embedding_error) for row in rows)


def _is_unchanged(document: WaitingDocument) -> ColumnElement[bool]:
    # The title is embedded together with every chunk, and is not part of the hash.
    return and_(
        documents.c.id == document.document_id,
        documents.c.chunks_hash == document.chunks_hash,
        documents.c.title == document.title,
    )


def _waiting_again() -> dict[str, object]:
    return {"embedding_due_at": database_time(), "embedding_tries": 0, "embedding_error": None}
