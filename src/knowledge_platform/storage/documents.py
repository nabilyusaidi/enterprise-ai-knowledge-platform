"""Stores documents together with their chunks.

Every function works inside the caller's transaction, so a page of items and the position of its
connector can be saved together.
"""

import asyncio
import math
from array import array
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from hashlib import sha256
from itertools import pairwise
from typing import Annotated, Self

from pgvector.sqlalchemy import Vector
from pydantic import AfterValidator, Field, Strict, model_validator
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    ColumnElement,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Row,
    Table,
    Text,
    UniqueConstraint,
    and_,
    bindparam,
    case,
    cast,
    delete,
    func,
    literal,
    null,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB, aggregate_order_by, insert
from sqlalchemy.ext.asyncio import AsyncConnection
from sqlalchemy.types import TypeEngine

from knowledge_platform.core import Document, ReadOnlyModel, RequiredText, SourceRef
from knowledge_platform.storage.content import (
    ACCESS_LABEL_FORM,
    ERROR_PATTERN,
    REF_LENGTHS,
    database_time,
    fields_to_json,
    fingerprint,
    has_row_id,
    in_ref_order,
    lock_missing_rows,
    lock_rows,
    matches_ref,
    values_table,
)
from knowledge_platform.storage.schema import metadata

# The size that the embedding model gives, see docs/decisions/0008-embedding-model.md.
EMBEDDING_SIZE = 1024
MAX_PASSAGE = 2**31 - 1

documents = Table(
    "documents",
    metadata,
    Column("id", BigInteger, Identity(always=True), primary_key=True),
    Column("source", Text, nullable=False),
    Column("instance", Text, nullable=False),
    Column("source_id", Text, nullable=False),
    Column("kind", Text, nullable=False),
    Column("title", Text, nullable=False),
    Column("access_label", Text, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    Column("text", Text, nullable=False),
    Column("metadata", JSONB, nullable=False),
    # Leaves out updated_at: a fresh copy of a file gets a new date with the same content.
    Column("content_hash", LargeBinary, nullable=False),
    # Of the chunks as they were stored. An embedding that is added later does not change it.
    Column("chunks_hash", LargeBinary, nullable=False),
    # When a worker may make the missing embeddings. None when nothing is missing, or when they
    # failed for good: then `embedding_error` says why.
    Column("embedding_due_at", DateTime(timezone=True)),
    Column("embedding_tries", Integer, nullable=False, server_default="0"),
    Column("embedding_error", Text),
    UniqueConstraint("source", "instance", "source_id"),
    CheckConstraint(REF_LENGTHS, name="ref_lengths"),
    CheckConstraint(ACCESS_LABEL_FORM, name="access_label"),
    CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata"),
    CheckConstraint("embedding_tries >= 0", name="embedding_tries"),
    CheckConstraint(f"embedding_error ~ '{ERROR_PATTERN}'", name="embedding_error"),
    CheckConstraint("(embedding_tries = 0) = (embedding_error IS NULL)", name="embedding_failure"),
)
Index(
    None,
    documents.c.embedding_due_at,
    documents.c.id,
    postgresql_where=documents.c.embedding_due_at.is_not(None),
)
# A chunk has no access label of its own: it always has the label of its document.
chunks = Table(
    "chunks",
    metadata,
    Column("document_id", ForeignKey("documents.id", ondelete="CASCADE"), primary_key=True),
    Column("passage", Integer, primary_key=True, autoincrement=False),
    Column("section", Text),
    Column("text", Text, nullable=False),
    Column("embedding", Vector(EMBEDDING_SIZE)),
    Column("embedding_model", Text),
    Column("splitting_version", Text, nullable=False),
    CheckConstraint("passage >= 0", name="passage"),
    CheckConstraint("(embedding IS NULL) = (embedding_model IS NULL)", name="embedding_model"),
)

_REF = ("source", "instance", "source_id")
_DETAILS = ("kind", "access_label", "updated_at", "metadata", "content_hash")
_EMBEDDING_STATE = ("embedding_due_at", "embedding_tries", "embedding_error")
_CHANGEABLE = (*_DETAILS, "title", "text", "chunks_hash", *_EMBEDDING_STATE)


def _to_stored_precision(values: tuple[float, ...]) -> tuple[float, ...]:
    # pgvector keeps 32 bits per number. Rounding here makes a chunk equal to its stored copy.
    rounded = tuple(array("f", values))
    if not all(map(math.isfinite, rounded)):
        raise ValueError("has a number that is too large")
    return rounded


type Embedding = Annotated[
    tuple[Annotated[float, Strict(), Field(allow_inf_nan=False)], ...],
    Field(min_length=EMBEDDING_SIZE, max_length=EMBEDDING_SIZE),
    AfterValidator(_to_stored_precision),
]


class Chunk(ReadOnlyModel):
    """One passage of a document.

    The embedding comes with the name of its model, because only embeddings of the same model can
    be compared. `splitting_version` names the rules that cut the document into passages.
    `section` is the heading that the passage stands under, with the headings above it.
    """

    passage: int = Field(ge=0, le=MAX_PASSAGE)
    section: RequiredText | None = None
    text: RequiredText
    embedding: Embedding | None = Field(default=None, repr=False)
    embedding_model: RequiredText | None = None
    splitting_version: RequiredText

    @model_validator(mode="after")
    def _embedding_names_its_model(self) -> Self:
        if (self.embedding is None) != (self.embedding_model is None):
            raise ValueError("an embedding and the name of its model belong together")
        return self


class ChunkedDocument(ReadOnlyModel):
    """A document and all its chunks, in order. Without a chunk no search could find it."""

    document: Document
    chunks: tuple[Chunk, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _passages_are_in_order(self) -> Self:
        if any(first.passage >= second.passage for first, second in pairwise(self.chunks)):
            raise ValueError("every passage number must be higher than the one before it")
        return self


@dataclass(frozen=True)
class StoredState:
    """How a stored document compares with a new version of it.

    `same_chunks` means that the new version would get the chunks that are stored: the title, the
    text and the splitting rules are the same. `other_model` means that a stored embedding was made
    by another model. Missing embeddings change neither of them.
    """

    same_chunks: bool
    other_model: bool


async def store_documents(connection: AsyncConnection, items: Iterable[ChunkedDocument]) -> int:
    """Add new documents and replace changed ones, each with all its chunks.

    Returns how many documents were written. A document that is already stored with the same
    content, date and chunks is not written again. When a document is in `items` more than once,
    the last one counts. A document with a chunk that has no embedding waits for its embeddings
    from now on.
    """
    latest = {item.document.ref: item for item in items}
    if not latest:
        return 0
    # A failure between the steps undoes all of them, even when the caller goes on and commits.
    async with connection.begin_nested():
        written = await _store_documents(connection, [latest[ref] for ref in in_ref_order(latest)])
        if written:
            await connection.execute(
                delete(chunks).where(has_row_id(chunks.c.document_id, written.values()))
            )
            await _add_chunks(
                connection,
                [(row_id, item) for ref, row_id in written.items() for item in latest[ref].chunks],
            )
    return len(written)


async def compare_documents(
    connection: AsyncConnection,
    items: Iterable[Document],
    *,
    embedding_model: str,
    splitting_version: str,
) -> dict[SourceRef, StoredState]:
    """Compare documents with what is stored, without reading a text or an embedding.

    A document that is not stored is left out. Lock the documents first, or the answer can be
    outdated before it is used.
    """
    columns = await asyncio.to_thread(_state_columns, list(items))
    rows = values_table("new", columns)
    of_document = select(1).where(chunks.c.document_id == documents.c.id)
    other_rules = chunks.c.splitting_version != splitting_version
    # False for a chunk without an embedding, because its model is NULL.
    other_model = chunks.c.embedding_model != embedding_model
    same_chunks = and_(
        documents.c.title == rows.c.title,
        func.sha256(func.convert_to(documents.c.text, "UTF8")) == rows.c.text_hash,
        of_document.exists(),
        ~of_document.where(other_rules).exists(),
    )
    result = await connection.execute(
        select(
            documents.c.source,
            documents.c.instance,
            documents.c.source_id,
            same_chunks.label("same_chunks"),
            of_document.where(other_model).exists().label("other_model"),
        ).join(rows, _same_ref(rows))
    )
    return {
        ref_of(row): StoredState(same_chunks=row.same_chunks, other_model=row.other_model)
        for row in result
    }


async def lock_documents(connection: AsyncConnection, refs: Iterable[SourceRef]) -> None:
    """Hold the stored documents with these refs until the transaction ends."""
    await lock_rows(connection, documents, refs)


async def update_details(connection: AsyncConnection, items: Iterable[Document]) -> set[SourceRef]:
    """Save everything except the title and the text, which the chunks are made from.

    Only for documents that `compare_documents` found with the same chunks in this transaction.
    Returns the documents that changed.
    """
    latest = {document.ref: document for document in items}
    found = [latest[ref] for ref in in_ref_order(latest)]
    details = await asyncio.to_thread(_detail_columns, found)
    rows = values_table("new", {**_ref_columns(found), **details})
    new = {name: rows.c[name] for name in _DETAILS} | {"metadata": cast(rows.c.metadata, JSONB)}
    result = await connection.execute(
        update(documents)
        .where(
            _same_ref(rows),
            or_(*(documents.c[name] != rows.c[name] for name in ("content_hash", "updated_at"))),
        )
        .values(new)
        .returning(documents.c.source, documents.c.instance, documents.c.source_id)
    )
    return set(map(ref_of, result))


def _same_ref(rows: Table) -> ColumnElement[bool]:
    return and_(*(documents.c[name] == rows.c[name] for name in _REF))


def ref_of(row: Row) -> SourceRef:
    return SourceRef(source=row.source, instance=row.instance, source_id=row.source_id)


async def _store_documents(
    connection: AsyncConnection, items: list[ChunkedDocument]
) -> dict[SourceRef, int]:
    """Return the row ids of the documents that were added or changed."""
    found = [item.document for item in items]
    details = await asyncio.to_thread(_detail_columns, found)
    # Outside the event loop, because a page can hold some megabytes of text.
    hashes = await asyncio.to_thread(lambda: [_chunks_hash(item.chunks) for item in items])
    rows = values_table(
        "new",
        {
            **_ref_columns(found),
            **details,
            "title": (Text(), [document.title for document in found]),
            "text": (Text(), [document.text for document in found]),
            "chunks_hash": (LargeBinary(), hashes),
            "waits": (
                Boolean(),
                [any(chunk.embedding is None for chunk in item.chunks) for item in items],
            ),
        },
    )
    values = {name: column for name, column in rows.c.items() if name != "waits"} | {
        "metadata": cast(rows.c.metadata, JSONB),
        "embedding_due_at": case((rows.c.waits, database_time())),
        "embedding_tries": literal(0),
        "embedding_error": null(),
    }
    statement = insert(documents).from_select(list(values), select(*values.values()))
    new = statement.excluded
    result = await connection.execute(
        statement.on_conflict_do_update(
            index_elements=["source", "instance", "source_id"],
            set_={name: new[name] for name in _CHANGEABLE},
            where=or_(
                *(
                    documents.c[name] != new[name]
                    for name in ("content_hash", "chunks_hash", "updated_at")
                )
            ),
        ).returning(
            documents.c.id, documents.c.source, documents.c.instance, documents.c.source_id
        )
    )
    return {ref_of(row): row.id for row in result}


def _ref_columns(found: list[Document]) -> dict[str, tuple[TypeEngine, list[object]]]:
    return {name: (Text(), [getattr(document.ref, name) for document in found]) for name in _REF}


def _state_columns(found: list[Document]) -> dict[str, tuple[TypeEngine, list[object]]]:
    return {
        **_ref_columns(found),
        "title": (Text(), [document.title for document in found]),
        "text_hash": (LargeBinary(), [_text_hash(document.text) for document in found]),
    }


def _detail_columns(found: list[Document]) -> dict[str, tuple[TypeEngine, list[object]]]:
    return {
        "kind": (Text(), [document.kind for document in found]),
        "access_label": (Text(), [document.access_label for document in found]),
        "updated_at": (DateTime(timezone=True), [document.updated_at for document in found]),
        "metadata": (Text(), [fields_to_json(document.metadata) for document in found]),
        "content_hash": (LargeBinary(), [_content_hash(document) for document in found]),
    }


async def _add_chunks(connection: AsyncConnection, items: list[tuple[int, Chunk]]) -> None:
    embeddings = await asyncio.to_thread(lambda: [_embedding_text(chunk) for _, chunk in items])
    rows = values_table(
        "new",
        {
            "document_id": (BigInteger(), [row_id for row_id, _ in items]),
            "passage": (Integer(), [chunk.passage for _, chunk in items]),
            "section": (Text(), [chunk.section for _, chunk in items]),
            "text": (Text(), [chunk.text for _, chunk in items]),
            "embedding": (Text(), bindparam("embeddings")),
            "embedding_model": (Text(), [chunk.embedding_model for _, chunk in items]),
            "splitting_version": (Text(), [chunk.splitting_version for _, chunk in items]),
        },
    )
    source = select(*(cast(c, Vector) if c.name == "embedding" else c for c in rows.c))
    statement = insert(chunks).from_select(list(rows.c.keys()), source)
    # Given here and not in the statement, which stays in memory for a while: 10 MB for 500 chunks.
    await connection.execute(statement, {"embeddings": embeddings})


async def load_documents(
    connection: AsyncConnection, refs: Iterable[SourceRef]
) -> dict[SourceRef, ChunkedDocument]:
    """Return the documents with these refs and their chunks. A ref that is not stored is left out.

    Both come from one statement, so a document never gets the chunks of another version. The
    chunks arrive as lists, so the text of a document is not repeated for each of them.
    """
    listed = {
        name: cast(chunks.c[name], Text) if name == "embedding" else chunks.c[name]
        for name in Chunk.model_fields
    }
    parts = (
        select(
            *(
                func.array_agg(aggregate_order_by(values, chunks.c.passage)).label(f"chunk_{name}")
                for name, values in listed.items()
            )
        )
        .where(chunks.c.document_id == documents.c.id)
        .lateral()
    )
    rows = await connection.execute(
        select(documents, parts).join(parts, true()).where(matches_ref(documents, refs))
    )
    found = map(_document_from_row, rows)
    return {item.document.ref: item for item in found}


def _document_from_row(row: Row) -> ChunkedDocument:
    columns = [row._mapping[f"chunk_{name}"] for name in Chunk.model_fields]
    found = [
        dict(zip(Chunk.model_fields, values, strict=True)) for values in zip(*columns, strict=True)
    ]
    return ChunkedDocument(
        document=Document(
            ref=ref_of(row),
            kind=row.kind,
            title=row.title,
            access_label=row.access_label,
            updated_at=row.updated_at,
            text=row.text,
            metadata=row.metadata,
        ),
        chunks=tuple(
            Chunk(**(values | {"embedding": _embedding_from_text(values["embedding"])}))
            for values in found
        ),
    )


async def delete_documents(connection: AsyncConnection, refs: Iterable[SourceRef]) -> int:
    """Delete the documents with these refs and their chunks. Returns how many documents."""
    row_ids = await lock_rows(connection, documents, refs)
    result = await connection.execute(delete(documents).where(has_row_id(documents.c.id, row_ids)))
    return result.rowcount


async def delete_missing_documents(
    connection: AsyncConnection, source: str, instance: str, kept: AbstractSet[str]
) -> int:
    """Delete the documents of this source whose source id is not in `kept`, with their chunks.

    Returns how many there were. An empty `kept` is refused.
    """
    row_ids = await lock_missing_rows(connection, documents, source, instance, kept)
    result = await connection.execute(delete(documents).where(has_row_id(documents.c.id, row_ids)))
    return result.rowcount


def _embedding_text(chunk: Chunk) -> str | None:
    if chunk.embedding is None:
        return None
    return embedding_to_text(chunk.embedding)


def embedding_to_text(values: Iterable[float]) -> str:
    """Write an embedding in the form that PostgreSQL casts to a vector."""
    return "[" + ",".join(map(repr, values)) + "]"


def _embedding_from_text(value: str | None) -> tuple[float, ...] | None:
    return None if value is None else tuple(map(float, value.strip("[]").split(",")))


def _content_hash(document: Document) -> bytes:
    fields = fields_to_json(document.metadata)
    return fingerprint(document.kind, document.title, document.access_label, document.text, fields)


def _text_hash(text: str) -> bytes:
    return sha256(text.encode()).digest()


def _chunks_hash(items: tuple[Chunk, ...]) -> bytes:
    return fingerprint(
        *(
            part
            for chunk in items
            for part in (
                str(chunk.passage),
                chunk.section,
                chunk.text,
                _embedding_text(chunk),
                chunk.embedding_model,
                chunk.splitting_version,
            )
        )
    )
