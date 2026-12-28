"""The job table: the API adds work, and workers claim it.

Every function runs in the caller's transaction. Commit a claim before starting the work, so other
workers see it. Finish a job in the transaction that stores its results, so both happen or neither.
"""

import json
import math
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from datetime import datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    model_validator,
)
from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Column,
    ColumnElement,
    DateTime,
    Identity,
    Index,
    Integer,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    case,
    func,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import JsonObject, ReadOnlyModel, RequiredText
from knowledge_platform.storage.schema import metadata

# The error of a job whose workers all stopped before they reported anything.
WORKER_STOPPED = "WorkerStopped"
MAX_WAIT = timedelta(days=1)
MAX_KIND_LENGTH = 63
MAX_KEY_LENGTH = 300
MAX_ATTEMPTS = 20
# A payload says where the work is, such as an id or a cursor. The data itself has its own tables.
# 8 KB is one page of PostgreSQL, so reading a job stays cheap.
MAX_PAYLOAD_BYTES = 8192

_TIME = DateTime(timezone=True)
_ERROR_PATTERN = "^[A-Za-z][A-Za-z0-9_.]{0,99}$"
# Written out in the queries too, because an index is used only for the condition it was made with.
_OPEN = "status IN ('waiting', 'running')"
_USED_UP = "status = 'running' AND attempts >= max_attempts"

jobs = Table(
    "jobs",
    metadata,
    Column("id", BigInteger, Identity(always=True), primary_key=True),
    Column("kind", Text, nullable=False),
    Column("key", Text, nullable=False),
    Column("payload", JSONB, nullable=False),
    Column("status", Text, nullable=False, server_default="waiting"),
    Column("attempts", Integer, nullable=False, server_default="0"),
    Column("max_attempts", Integer, nullable=False),
    # When a worker may take the job. For a running job, that is when its claim ends.
    Column("claimable_at", _TIME, nullable=False, server_default=func.now()),
    Column("claim_token", Uuid),
    Column("last_error", Text),
    Column("created_at", _TIME, nullable=False, server_default=func.now()),
    Column("ended_at", _TIME),
    UniqueConstraint("kind", "key"),
    CheckConstraint("status IN ('waiting', 'running', 'finished', 'failed')", name="status"),
    CheckConstraint(f"length(kind) BETWEEN 1 AND {MAX_KIND_LENGTH}", name="kind"),
    CheckConstraint(f"length(key) BETWEEN 1 AND {MAX_KEY_LENGTH}", name="key"),
    CheckConstraint(f"octet_length(payload::text) <= {MAX_PAYLOAD_BYTES}", name="payload"),
    CheckConstraint(f"max_attempts BETWEEN 1 AND {MAX_ATTEMPTS}", name="max_attempts"),
    CheckConstraint("attempts BETWEEN 0 AND max_attempts", name="attempts"),
    CheckConstraint("(status = 'running') = (claim_token IS NOT NULL)", name="claim"),
    CheckConstraint("(status IN ('finished', 'failed')) = (ended_at IS NOT NULL)", name="end"),
    CheckConstraint(f"last_error ~ '{_ERROR_PATTERN}'", name="last_error"),
)
Index(
    None,
    jobs.c.claimable_at,
    jobs.c.id,
    postgresql_where=text(_OPEN),
)
Index("ix_jobs_used_up", jobs.c.claimable_at, postgresql_where=text(_USED_UP))


class JobStatus(StrEnum):
    WAITING = "waiting"
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"


class ClaimLostError(Exception):
    """The claim ended and the job moved on. The caller must roll back what it did for the job."""


def _reject_unstorable[T](value: T) -> T:
    # PostgreSQL would refuse these too, but its error message quotes the payload.
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("must not contain a NUL character")
        if any("\ud800" <= character <= "\udfff" for character in value):
            raise ValueError("must not contain half of a surrogate pair")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("must not contain NaN or an infinite number")
    elif isinstance(value, Mapping):
        for name, item in value.items():
            _reject_unstorable(name)
            _reject_unstorable(item)
    elif isinstance(value, tuple):
        for item in value:
            _reject_unstorable(item)
    return value


def _stored_size(payload: Mapping[str, object]) -> int:
    added_quotes = 0

    def as_stored(value: object) -> object:
        nonlocal added_quotes
        # PostgreSQL writes a number such as 1e300 with all its zeros. As text it gets two quotes
        # that are not stored.
        if isinstance(value, float):
            added_quotes += 2
            return format(Decimal(repr(value)), "f")
        if isinstance(value, Mapping):
            return {name: as_stored(item) for name, item in value.items()}
        if isinstance(value, tuple):
            return [as_stored(item) for item in value]
        return value

    return len(json.dumps(as_stored(payload), ensure_ascii=False).encode()) - added_quotes


def _check_payload(payload: Mapping[str, object]) -> Mapping[str, object]:
    _reject_unstorable(payload)
    if _stored_size(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"must be at most {MAX_PAYLOAD_BYTES} bytes, so pass an id, not the data")
    return payload


type ClaimTime = Annotated[timedelta, Field(gt=timedelta(0), le=MAX_WAIT)]
type Wait = Annotated[timedelta, Field(ge=timedelta(0), le=MAX_WAIT)]
# A name such as "TemporaryConnectorError". It has no spaces, so source text does not fit in it.
type ErrorName = Annotated[str, StringConstraints(pattern=_ERROR_PATTERN)]

_CLAIM_TIME = TypeAdapter[timedelta](ClaimTime)
_ERROR_NAME = TypeAdapter[str](ErrorName, config=ConfigDict(hide_input_in_errors=True))


class NewJob(ReadOnlyModel):
    """Work to add. The same `kind` and `key` always mean the same job."""

    kind: RequiredText = Field(max_length=MAX_KIND_LENGTH)
    key: RequiredText = Field(max_length=MAX_KEY_LENGTH)
    payload: Annotated[JsonObject, AfterValidator(_check_payload)] = Field(repr=False)
    max_attempts: int = Field(default=5, ge=1, le=MAX_ATTEMPTS)


class AddedJob(ReadOnlyModel):
    """`created` is false when the job already existed. It then keeps its first payload."""

    job_id: int
    status: JobStatus
    created: bool


class ClaimedJob(ReadOnlyModel):
    """A job this worker may work on until its claim ends. `attempt` counts from 1."""

    job_id: int
    kind: str
    key: str
    payload: JsonObject = Field(repr=False)
    attempt: int
    claim_token: UUID


class RetryWait(ReadOnlyModel):
    """How long a failed job waits: `first`, then twice as long each time, up to `longest`."""

    first: Wait = timedelta(seconds=30)
    longest: Wait = timedelta(hours=1)

    @model_validator(mode="after")
    def _longest_is_not_the_shortest(self) -> Self:
        if self.longest < self.first:
            raise ValueError("longest must not be shorter than first")
        return self

    def after(self, attempt: int) -> timedelta:
        return min(self.first * 2 ** (attempt - 1), self.longest)


async def add_job(connection: AsyncConnection, job: NewJob) -> AddedJob:
    """Add the job, or return the one that already has this kind and key."""
    statement = (
        insert(jobs)
        .values(**job.model_dump())
        .on_conflict_do_nothing(index_elements=["kind", "key"])
        .returning(jobs.c.id, jobs.c.status)
    )
    row = (await connection.execute(statement)).one_or_none()
    created = row is not None
    if row is None:
        existing = select(jobs.c.id, jobs.c.status).where(
            jobs.c.kind == job.kind, jobs.c.key == job.key
        )
        row = (await connection.execute(existing)).one()
    return AddedJob(job_id=row.id, status=row.status, created=created)


async def claim_job(
    connection: AsyncConnection, kinds: AbstractSet[str], *, claim_time: timedelta
) -> ClaimedJob | None:
    """Take the job of these kinds that has been due the longest, or None when none is due.

    After `claim_time` another worker may take it, so extend the claim during long work.
    """
    if not kinds:
        raise ValueError("kinds must name at least one kind of job")
    claim_time = _CLAIM_TIME.validate_python(claim_time)
    due = (jobs.c.claimable_at <= _now(), jobs.c.kind.in_(sorted(kinds)))
    # Its workers stopped without a word every time, so trying again would never end.
    used_up = select(jobs.c.id).where(text(_USED_UP), *due).with_for_update(skip_locked=True)
    await connection.execute(
        update(jobs).where(jobs.c.id.in_(used_up)).values(_ended(JobStatus.FAILED, WORKER_STOPPED))
    )
    # SKIP LOCKED passes over a job that another worker is claiming at this moment.
    next_job = (
        select(jobs.c.id)
        .where(text(_OPEN), *due, jobs.c.attempts < jobs.c.max_attempts)
        .order_by(jobs.c.claimable_at, jobs.c.id)
        .limit(1)
        .with_for_update(skip_locked=True)
        .scalar_subquery()
    )
    statement = (
        update(jobs)
        .where(jobs.c.id == next_job)
        .values(
            status=JobStatus.RUNNING,
            attempts=jobs.c.attempts + 1,
            claimable_at=_now() + claim_time,
            claim_token=func.gen_random_uuid(),
        )
        .returning(jobs)
    )
    row = (await connection.execute(statement)).one_or_none()
    if row is None:
        return None
    return ClaimedJob(
        job_id=row.id,
        kind=row.kind,
        key=row.key,
        payload=row.payload,
        attempt=row.attempts,
        claim_token=row.claim_token,
    )


async def extend_claim(
    connection: AsyncConnection, job: ClaimedJob, *, claim_time: timedelta
) -> None:
    """Keep the job for `claim_time` from now. Raises ClaimLostError when it is not ours."""
    claim_time = _CLAIM_TIME.validate_python(claim_time)
    await _change(connection, job, {"claimable_at": _now() + claim_time})


async def finish_job(connection: AsyncConnection, job: ClaimedJob) -> None:
    """Mark the job as done. Raises ClaimLostError when it is not ours."""
    await _change(connection, job, _ended(JobStatus.FINISHED, None))


async def fail_job(connection: AsyncConnection, job: ClaimedJob, *, error: str) -> None:
    """Stop the job for good, because a retry will not help.

    `error` is a name such as "ConnectorError", never a message: messages can quote the source.
    Raises ClaimLostError when the job is not ours.
    """
    error = _ERROR_NAME.validate_python(error)
    await _change(connection, job, _ended(JobStatus.FAILED, error))


async def retry_job(
    connection: AsyncConnection,
    job: ClaimedJob,
    *,
    error: str,
    wait: RetryWait,
    retry_after: float | None = None,
) -> JobStatus:
    """Let the job run again later, or fail it when this was its last attempt.

    `retry_after` is a wait in seconds that the source asked for, and replaces the growing wait.
    It counts for a day at most. `error` follows the rules of `fail_job`.
    Raises ClaimLostError when the job is not ours.
    """
    error = _ERROR_NAME.validate_python(error)
    if retry_after is None:
        delay = wait.after(job.attempt)
    elif retry_after >= 0:
        delay = timedelta(seconds=min(retry_after, MAX_WAIT.total_seconds()))
    else:
        raise ValueError("retry_after must be zero or more seconds")
    is_last = jobs.c.attempts >= jobs.c.max_attempts
    status = await _change(
        connection,
        job,
        {
            "status": case((is_last, JobStatus.FAILED), else_=JobStatus.WAITING),
            "claimable_at": _now() + delay,
            "claim_token": None,
            "last_error": error,
            "ended_at": case((is_last, _now())),
        },
    )
    return JobStatus(status)


def _now() -> ColumnElement[datetime]:
    # The database's clock, because the clocks of two workers can differ. Unlike now(), it does
    # not stand still during a transaction, and unlike clock_timestamp() it can use the index.
    return func.statement_timestamp(type_=_TIME)


def _ended(status: JobStatus, error: str | None) -> dict[str, object]:
    return {"status": status, "claim_token": None, "last_error": error, "ended_at": _now()}


async def _change(
    connection: AsyncConnection, job: ClaimedJob, values: Mapping[str, object]
) -> str:
    """Change the job and return its new status, but only while this claim is the newest one."""
    statement = (
        update(jobs)
        .where(jobs.c.id == job.job_id, jobs.c.claim_token == job.claim_token)
        .values(values)
        .returning(jobs.c.status)
    )
    status = await connection.scalar(statement)
    if status is None:
        raise ClaimLostError(f"job {job.job_id} is no longer held by this claim")
    return status
