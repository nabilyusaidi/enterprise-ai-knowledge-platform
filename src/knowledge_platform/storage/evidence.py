"""Stores copies of evidence with two hashes. The app account only adds rows and never changes one.

Every function uses the caller's transaction, and the caller commits it.
"""

import json
import logging
from collections.abc import Iterable, Set
from hashlib import sha256
from typing import Self
from uuid import UUID, uuid7

from pydantic import Field, TypeAdapter, ValidationError, model_validator
from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    Index,
    LargeBinary,
    RowMapping,
    Table,
    Text,
    Uuid,
    func,
    insert,
    select,
)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import Evidence, RawItem, ReadOnlyModel, SourceHash, UtcDatetime
from knowledge_platform.storage.database import describe_database_error, is_database_outage
from knowledge_platform.storage.schema import metadata

logger = logging.getLogger(__name__)

_HASH_BYTES = 32
_EVIDENCE: TypeAdapter[Evidence] = TypeAdapter(Evidence)

saved_evidence = Table(
    "saved_evidence",
    metadata,
    Column("id", Uuid, primary_key=True),
    # Text instead of JSON or JSONB: the hash belongs to these exact characters.
    Column("copy_json", Text, nullable=False),
    Column("copy_hash", LargeBinary, nullable=False),
    Column("source_hash", LargeBinary, nullable=False),
    Column("read_at", DateTime(timezone=True), nullable=False),
    # The clean-up counts from this time. The app account cannot write it.
    Column("saved_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    CheckConstraint(f"octet_length(copy_hash) = {_HASH_BYTES}", name="copy_hash"),
    CheckConstraint(f"octet_length(source_hash) = {_HASH_BYTES}", name="source_hash"),
    # Python cannot read a time outside these years, and one such row would stop a whole load.
    CheckConstraint(
        "read_at >= '0001-01-01 00:00:00+00' AND read_at < '10000-01-01 00:00:00+00'",
        name="read_at",
    ),
)
Index("ix_saved_evidence_saved_at", saved_evidence.c.saved_at)


class EvidenceNotSavedError(Exception):
    """The evidence could not be stored. `is_outage` says that the database could not be used."""

    def __init__(self, message: str, *, is_outage: bool) -> None:
        super().__init__(message)
        self.is_outage = is_outage


class NewEvidence(ReadOnlyModel):
    """One piece of evidence as the person saw it.

    `source_hash` comes with the evidence from a live search, or from `hash_source_item`.
    """

    # Left out of repr, which often ends up in logs.
    evidence: Evidence = Field(repr=False)
    source_hash: SourceHash
    read_at: UtcDatetime

    @model_validator(mode="after")
    def _has_one_source_hash(self) -> Self:
        if self.evidence.source_hash not in {None, self.source_hash}:
            raise ValueError("source_hash is not the one that the evidence carries")
        return self


class SavedEvidence(NewEvidence):
    evidence_id: UUID
    saved_at: UtcDatetime


class LoadedEvidence(ReadOnlyModel):
    """What was found, in the order it was asked for.

    `damaged` holds the ids of copies that no longer fit their hash or cannot be read. It does not
    depend on the labels of the person, because the label in a damaged copy cannot be trusted.
    `unavailable` holds the ids that are not stored, or whose label the person lacks. The two are
    not told apart.
    """

    evidence: tuple[SavedEvidence, ...]
    damaged: tuple[UUID, ...] = ()
    unavailable: tuple[UUID, ...] = ()


def hash_source_item(item: RawItem) -> bytes:
    """Return the SHA-256 of an item as its source sent it, before mapping."""
    # Not mode="json": a key with half of a surrogate pair stops it, with an error that shows it.
    return _hash(_to_json(item.model_dump(include={"payload"})["payload"]))


async def save_evidence(
    connection: AsyncConnection, items: Iterable[NewEvidence]
) -> tuple[UUID, ...]:
    """Store the evidence and return the new ids, in the same order.

    Raises EvidenceNotSavedError. Nothing of this call is stored then, and the caller ends the
    transaction.
    """
    rows = []
    for item in items:
        row = _to_row(item)
        if row is None:
            raise EvidenceNotSavedError(
                "the evidence could not be saved: a copy would not read back unchanged",
                is_outage=False,
            )
        rows.append(row)
    if not rows:
        return ()
    try:
        # One statement for each row, sent together, so the time limit counts for one row.
        await connection.execute(insert(saved_evidence), rows)
    except SQLAlchemyError as error:
        problem = EvidenceNotSavedError(
            f"the evidence could not be saved: {describe_database_error(error)}",
            is_outage=is_database_outage(error),
        )
    else:
        return tuple(row["id"] for row in rows)
    # Raised out here, because the database error holds the copy and would be attached to it.
    raise problem


async def load_evidence(
    connection: AsyncConnection, evidence_ids: Iterable[UUID], access_labels: Set[str]
) -> LoadedEvidence:
    """Return the evidence with these ids. Each copy is compared with its hash first.

    A damaged copy is never returned. Its id is logged and returned in `damaged`.

    The label is the one from when the evidence was saved, so this alone never decides what is
    shown. Only `read_saved_evidence` of the retrieval package calls it, and asks the source too.
    """
    wanted = tuple(dict.fromkeys(evidence_ids))
    allowed = frozenset(access_labels)
    result = await connection.execute(
        select(saved_evidence).where(saved_evidence.c.id.in_(wanted))
    )
    rows = {row["id"]: row for row in result.mappings()}
    found: list[SavedEvidence] = []
    damaged: list[UUID] = []
    unavailable: list[UUID] = []
    for evidence_id in wanted:
        row = rows.get(evidence_id)
        if row is None:
            unavailable.append(evidence_id)
            continue
        saved = _to_evidence(row)
        if saved is None:
            damaged.append(evidence_id)
        elif saved.evidence.access_label not in allowed:
            unavailable.append(evidence_id)
        else:
            found.append(saved)
    return LoadedEvidence(
        evidence=tuple(found), damaged=tuple(damaged), unavailable=tuple(unavailable)
    )


def _to_row(item: NewEvidence) -> dict[str, object] | None:
    """Return the row, or None when the copy would not read back unchanged."""
    try:
        copy_json = _to_json(item.evidence.model_dump(mode="json"))
        # The hash of the source has its own column, so the copy is without it.
        as_copied = item.evidence.model_copy(update={"source_hash": None})
        is_unchanged = _EVIDENCE.validate_json(copy_json) == as_copied
    # Text that cannot be written or read again. The error holds the text, so it ends here.
    except ValueError:
        return None
    if not is_unchanged:
        return None
    return {
        "id": uuid7(),
        "copy_json": copy_json,
        "copy_hash": _hash(copy_json),
        "source_hash": item.source_hash,
        "read_at": item.read_at,
    }


def _to_evidence(row: RowMapping) -> SavedEvidence | None:
    """Return the evidence, or None when it is damaged. Logs the id and never the content."""
    if _hash(row["copy_json"]) != row["copy_hash"]:
        logger.error("Saved evidence does not fit its hash evidence_id=%s", row["id"])
        return None
    try:
        return SavedEvidence(
            evidence_id=row["id"],
            evidence=_EVIDENCE.validate_json(row["copy_json"]),
            source_hash=row["source_hash"],
            read_at=row["read_at"],
            saved_at=row["saved_at"],
        )
    except ValidationError:
        logger.error("Saved evidence cannot be read evidence_id=%s", row["id"])  # noqa: TRY400
        return None


def _to_json(value: object) -> str:
    """Write JSON, always in the same form. Another form would make every stored hash wrong."""
    return json.dumps(value, sort_keys=True)


def _hash(text: str) -> bytes:
    return sha256(text.encode()).digest()
