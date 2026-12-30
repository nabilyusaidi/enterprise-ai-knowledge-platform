"""Helpers shared by the storage modules: JSON, fingerprints, bulk statements, time and errors."""

import json
from collections.abc import Iterable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import datetime
from decimal import Decimal
from hashlib import sha256

from sqlalchemy import (
    ARRAY,
    BigInteger,
    BindParameter,
    ColumnElement,
    DateTime,
    Table,
    Text,
    and_,
    cast,
    collate,
    column,
    func,
    select,
)
from sqlalchemy.ext.asyncio import AsyncConnection
from sqlalchemy.types import TypeEngine

from knowledge_platform.core import FieldValue, SourceRef

ACCESS_LABEL_FORM = "access_label ~ '^[a-z][a-z0-9_-]{0,62}$'"
# The same limits as SourceRef.
REF_LENGTHS = (
    "char_length(source) <= 63 AND char_length(instance) <= 63 AND char_length(source_id) <= 512"
)

# The name of an error, such as "TemporaryConnectorError". Source text does not fit in it.
ERROR_PATTERN = "^[A-Za-z][A-Za-z0-9_.]{0,99}$"


def database_time() -> ColumnElement[datetime]:
    """The database's clock, because the clocks of two workers can differ.

    Unlike now(), it does not stand still during a transaction, and unlike clock_timestamp() it
    can use an index.
    """
    return func.statement_timestamp(type_=DateTime(timezone=True))


def fields_to_json(fields: Mapping[str, FieldValue]) -> str:
    """Write fields as JSON, always in the same order.

    PostgreSQL writes 1e+16 back as a whole number, so decimal numbers keep a decimal point here.
    It has no negative zero: -0.0 comes back as 0.0.
    """
    entries = (f"{json.dumps(name)}: {_to_json(fields[name])}" for name in sorted(fields))
    return "{" + ", ".join(entries) + "}"


def _to_json(value: FieldValue) -> str:
    if not isinstance(value, float):
        return json.dumps(value)
    digits = format(Decimal(repr(value)), "f")
    return digits if "." in digits else f"{digits}.0"


def fingerprint(*parts: str | None) -> bytes:
    """Return a hash that is the same only when every part is the same."""
    return sha256(json.dumps(parts).encode()).digest()


def values_table(
    name: str, columns: Mapping[str, tuple[TypeEngine, Sequence[object] | BindParameter]]
) -> Table:
    """Return rows to select from. Each column is one array parameter, whatever the row count.

    A column can also be a named parameter, whose values are given when the statement runs.
    """
    arrays = [
        cast(values if isinstance(values, BindParameter) else list(values), ARRAY(kind))
        for kind, values in columns.values()
    ]
    names = [column(title, kind) for title, (kind, _) in columns.items()]
    return func.unnest(*arrays).table_valued(*names, name=name).render_derived()


def matches_ref(table: Table, refs: Iterable[SourceRef]) -> ColumnElement[bool]:
    """Return the condition that a row belongs to one of these refs."""
    ordered = in_ref_order(refs)
    wanted = values_table(
        "wanted",
        {
            "source": (Text(), [ref.source for ref in ordered]),
            "instance": (Text(), [ref.instance for ref in ordered]),
            "source_id": (Text(), [ref.source_id for ref in ordered]),
        },
    )
    return (
        select(1)
        .select_from(wanted)
        .where(and_(*(table.c[name] == wanted.c[name] for name in wanted.c.keys())))  # noqa: SIM118
        .exists()
    )


def has_row_id(id_column: ColumnElement[int], row_ids: Iterable[int]) -> ColumnElement[bool]:
    """Return the condition that a row has one of these ids, as one parameter for any number."""
    return id_column == func.any(cast(list(row_ids), ARRAY(BigInteger)))


async def lock_rows(
    connection: AsyncConnection, table: Table, refs: Iterable[SourceRef]
) -> list[int]:
    """Lock the rows with these refs, in the order of `in_ref_order`. Returns their row ids."""
    # Collation C sorts by character code, as Python does. Another one would give another order.
    order = [collate(table.c[name], "C") for name in ("source", "instance", "source_id")]
    rows = await connection.scalars(
        select(table.c.id).where(matches_ref(table, refs)).order_by(*order).with_for_update()
    )
    return list(rows)


async def lock_missing_rows(
    connection: AsyncConnection,
    table: Table,
    source: str,
    instance: str,
    kept: AbstractSet[str],
) -> list[int]:
    """Lock the rows of this source whose source id is not in `kept`, in the same order."""
    if not kept:
        raise ValueError("kept is empty, and that would remove everything the source has")
    listed = values_table("kept", {"source_id": (Text(), sorted(kept))})
    is_kept = select(1).select_from(listed).where(listed.c.source_id == table.c.source_id)
    rows = await connection.scalars(
        select(table.c.id)
        .where(table.c.source == source, table.c.instance == instance, ~is_kept.exists())
        .order_by(collate(table.c.source_id, "C"))
        .with_for_update()
    )
    return list(rows)


def in_ref_order(refs: Iterable[SourceRef]) -> list[SourceRef]:
    """Return each ref once, in the order in which every transaction locks its rows.

    Two transactions that lock the same rows in different orders can block each other for ever.
    """
    return sorted(set(refs), key=lambda ref: (ref.source, ref.instance, ref.source_id))
