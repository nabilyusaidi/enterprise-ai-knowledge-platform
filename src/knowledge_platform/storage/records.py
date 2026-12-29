"""Stores records.

Every function works inside the caller's transaction, so a page of items and the position of its
connector can be saved together.
"""

from collections.abc import Iterable
from collections.abc import Set as AbstractSet

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    Identity,
    Index,
    LargeBinary,
    Row,
    Table,
    Text,
    UniqueConstraint,
    cast,
    delete,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import Record, SourceRef
from knowledge_platform.storage.content import (
    ACCESS_LABEL_FORM,
    REF_LENGTHS,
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

records = Table(
    "records",
    metadata,
    Column("id", BigInteger, Identity(always=True), primary_key=True),
    Column("source", Text, nullable=False),
    Column("instance", Text, nullable=False),
    Column("source_id", Text, nullable=False),
    Column("kind", Text, nullable=False),
    Column("title", Text, nullable=False),
    Column("access_label", Text, nullable=False),
    Column("occurred_at", DateTime(timezone=True)),
    Column("fields", JSONB, nullable=False),
    Column("content_hash", LargeBinary, nullable=False),
    UniqueConstraint("source", "instance", "source_id"),
    CheckConstraint(REF_LENGTHS, name="ref_lengths"),
    CheckConstraint(ACCESS_LABEL_FORM, name="access_label"),
    CheckConstraint("jsonb_typeof(fields) = 'object'", name="fields"),
)
# Covers exact filters (the @> operator) on the fields of every pack.
Index(
    "ix_records_fields",
    records.c.fields,
    postgresql_using="gin",
    postgresql_ops={"fields": "jsonb_path_ops"},
)
# The id puts records with the same time in a fixed order.
Index(
    "ix_records_source_occurred_at",
    records.c.source,
    records.c.occurred_at.desc().nulls_last(),
    records.c.id.desc(),
)

_CHANGEABLE = ("kind", "title", "access_label", "occurred_at", "fields", "content_hash")


async def store_records(connection: AsyncConnection, items: Iterable[Record]) -> int:
    """Add new records and replace changed ones. Returns how many rows were written.

    A record that is already stored with the same content is not written again. When a record is
    in `items` more than once, the last one counts.
    """
    latest = {item.ref: item for item in items}
    if not latest:
        return 0
    ordered = [latest[ref] for ref in in_ref_order(latest)]
    fields = [fields_to_json(item.fields) for item in ordered]
    rows = values_table(
        "new",
        {
            "source": (Text(), [item.ref.source for item in ordered]),
            "instance": (Text(), [item.ref.instance for item in ordered]),
            "source_id": (Text(), [item.ref.source_id for item in ordered]),
            "kind": (Text(), [item.kind for item in ordered]),
            "title": (Text(), [item.title for item in ordered]),
            "access_label": (Text(), [item.access_label for item in ordered]),
            "occurred_at": (DateTime(timezone=True), [item.occurred_at for item in ordered]),
            "fields": (Text(), fields),
            "content_hash": (
                LargeBinary(),
                [_hash(item, text) for item, text in zip(ordered, fields, strict=True)],
            ),
        },
    )
    source = select(*(cast(c, JSONB) if c.name == "fields" else c for c in rows.c))
    statement = insert(records).from_select(list(rows.c.keys()), source)
    result = await connection.execute(
        statement.on_conflict_do_update(
            index_elements=["source", "instance", "source_id"],
            set_={name: statement.excluded[name] for name in _CHANGEABLE},
            where=records.c.content_hash != statement.excluded.content_hash,
        ),
        # Without this, SQLAlchemy reports -1 for an INSERT.
        execution_options={"preserve_rowcount": True},
    )
    return result.rowcount


async def load_records(
    connection: AsyncConnection, refs: Iterable[SourceRef]
) -> dict[SourceRef, Record]:
    """Return the records with these refs. A ref that is not stored is left out."""
    rows = await connection.execute(select(records).where(matches_ref(records, refs)))
    return {record.ref: record for record in map(record_from_row, rows)}


async def delete_records(connection: AsyncConnection, refs: Iterable[SourceRef]) -> int:
    """Delete the records with these refs. Returns how many there were."""
    row_ids = await lock_rows(connection, records, refs)
    result = await connection.execute(delete(records).where(has_row_id(records.c.id, row_ids)))
    return result.rowcount


async def delete_missing_records(
    connection: AsyncConnection, source: str, instance: str, kept: AbstractSet[str]
) -> int:
    """Delete the records of this source whose source id is not in `kept`.

    Returns how many there were. An empty `kept` is refused.
    """
    row_ids = await lock_missing_rows(connection, records, source, instance, kept)
    result = await connection.execute(delete(records).where(has_row_id(records.c.id, row_ids)))
    return result.rowcount


def record_from_row(row: Row) -> Record:
    return Record(
        ref=SourceRef(source=row.source, instance=row.instance, source_id=row.source_id),
        kind=row.kind,
        title=row.title,
        access_label=row.access_label,
        occurred_at=row.occurred_at,
        fields=row.fields,
    )


def _hash(item: Record, fields: str) -> bytes:
    occurred_at = None if item.occurred_at is None else item.occurred_at.isoformat()
    return fingerprint(item.kind, item.title, item.access_label, occurred_at, fields)
