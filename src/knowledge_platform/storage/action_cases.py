"""Stores proposed actions and their log. The app account only adds rows and never changes one.

Every function uses the caller's transaction, and the caller commits it.
"""

import json
import logging
from collections.abc import Collection, Iterable, Sequence, Set
from itertools import groupby

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import (
    CheckConstraint,
    Column,
    ColumnElement,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    RowMapping,
    Select,
    Table,
    Text,
    and_,
    cast,
    literal,
    literal_column,
    or_,
    select,
    tuple_,
    union_all,
)
from sqlalchemy import case as case_when
from sqlalchemy.dialects.postgresql import ARRAY, JSON, insert
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import (
    ActionCase,
    ActionLogEntry,
    ActionStatus,
    JsonObject,
    ReadOnlyModel,
)
from knowledge_platform.storage.schema import metadata

logger = logging.getLogger(__name__)

MAX_QUEUE_LENGTH = 100
_WAITING = (ActionStatus.WAITING_FOR_APPROVAL, ActionStatus.WAITING_FOR_REVIEW)
# In front of the columns of the log, where a query also returns those of the case.
_STEP = "step_"
_TIMES_ARE_READABLE = "times_are_readable"
_JSON_OBJECT = TypeAdapter[JsonObject](JsonObject)

# JSON instead of JSONB: it keeps the exact text, so 1e16 stays a decimal number, and it accepts
# character 0, which a source can send back in a receipt.
action_cases = Table(
    "action_cases",
    metadata,
    Column("case_id", Text, primary_key=True),
    Column("source", Text, nullable=False),
    Column("instance", Text, nullable=False),
    Column("action", Text, nullable=False),
    Column("approval", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("citations", JSON, nullable=False),
    Column("access_labels", ARRAY(Text), nullable=False),
    # A trigger on action_log copies these from the newest step. The app account cannot write them.
    Column("steps", Integer, server_default="0", nullable=False),
    Column("status", Text),
    Column("changed_at", DateTime(timezone=True)),
    CheckConstraint("cardinality(access_labels) > 0", name="has_access_label"),
)

action_log = Table(
    "action_log",
    metadata,
    Column("case_id", Text, ForeignKey("action_cases.case_id"), primary_key=True),
    Column("step", Integer, primary_key=True, autoincrement=False),
    Column("event", Text, nullable=False),
    Column("at", DateTime(timezone=True), nullable=False),
    # Only for a result that came in with a time before the last step.
    Column("reported_at", DateTime(timezone=True)),
    Column("person", Text),
    Column("arguments", JSON(none_as_null=True)),
    Column("receipt", JSON(none_as_null=True)),
    Column("comment", Text, nullable=False),
    # The status after this step.
    Column("status", Text, nullable=False),
    CheckConstraint("step >= 1", name="step_starts_at_one"),
    CheckConstraint("isfinite(at)", name="real_time"),
    CheckConstraint(
        "reported_at >= '0001-01-01 00:00:00+00' AND reported_at < at", name="reported_time"
    ),
)

# Written as fixed text, or PostgreSQL cannot match the queue's condition with this index.
_IS_WAITING = action_cases.c.status.in_([literal_column(f"'{status}'") for status in _WAITING])
Index(
    "ix_action_cases_waiting",
    action_cases.c.changed_at,
    action_cases.c.case_id,
    postgresql_where=_IS_WAITING,
)


class ActionCaseExistsError(Exception):
    """A case with this id is already stored."""


class OutdatedActionCaseError(Exception):
    """The stored case is not the one this step was based on. Load it again and decide again."""


class StoredActionCaseError(Exception):
    """The stored rows are not a possible case. Someone has to look at the database."""


class ApprovalQueue(ReadOnlyModel):
    """Cases waiting for a person. `has_more` is true when the limit cut the list short.

    `damaged` holds the ids of cases that were skipped, because their stored rows are not a
    possible case. Someone has to look at those in the database.
    """

    cases: tuple[ActionCase, ...]
    has_more: bool
    damaged: tuple[str, ...] = ()


class _StepTakenError(Exception):
    """Another transaction stored this step first."""


class _UnreadableJsonError(Exception):
    """PostgreSQL stored this JSON, but the platform cannot read it or cannot save it again."""


async def add_action_case(connection: AsyncConnection, case: ActionCase) -> None:
    """Store a new case. Raises ActionCaseExistsError when its id is taken."""
    added = await connection.scalar(
        insert(action_cases)
        .values(
            **case.model_dump(mode="json", exclude={"log", "access_labels"}),
            access_labels=sorted(case.access_labels),
        )
        .on_conflict_do_nothing()
        .returning(action_cases.c.case_id)
    )
    if added is None:
        raise ActionCaseExistsError(f"the action case {case.case_id!r} is already stored")
    await _add_steps(connection, case, first=1)


async def save_action_case(connection: AsyncConnection, case: ActionCase) -> None:
    """Add the new steps of a case. A case of which every step is stored counts as saved.

    Raises OutdatedActionCaseError when another step was stored since the case was loaded, or
    when anything but the end of the log differs. Nothing is stored then.
    """
    stored = await _load_stored(connection, case)
    if _begins_with(stored, case):
        return
    if not _begins_with(case, stored):
        raise _outdated(case)
    try:
        await _add_steps(connection, case, first=len(stored.log) + 1)
    except _StepTakenError:
        pass
    else:
        return
    # Someone was faster. When it was a retry of this same save, all is well.
    if not _begins_with(await _load_stored(connection, case), case):
        raise _outdated(case)


async def load_action_case(
    connection: AsyncConnection, case_id: str, access_labels: Set[str]
) -> ActionCase | None:
    """Return the case, or None when it does not exist or the person lacks one of its labels.

    The two are not told apart, so an answer never reveals a case the person may not see.
    Raises StoredActionCaseError when the stored rows are not a possible case.
    """
    allowed = await connection.scalar(
        select(action_cases.c.case_id).where(
            action_cases.c.case_id == case_id,
            action_cases.c.access_labels.contained_by(sorted(access_labels)),
        )
    )
    if allowed is None:
        return None
    return _to_case((await _read(connection, [case_id]))[case_id])


async def load_approval_queue(
    connection: AsyncConnection, access_labels: Set[str], *, limit: int
) -> ApprovalQueue:
    """Return the cases waiting for approval or review, the longest waiting first.

    Only cases of which the person holds every label are returned. A damaged case is skipped, so
    it cannot hold up the others. Its id is logged and returned in `damaged`.
    """
    if not 1 <= limit <= MAX_QUEUE_LENGTH:
        raise ValueError(f"limit must be from 1 to {MAX_QUEUE_LENGTH}")
    cases: list[ActionCase] = []
    damaged: list[str] = []
    after: RowMapping | None = None
    # One more than the limit tells whether there are more. Skipped cases can need a next round.
    while len(cases) <= limit:
        page = await connection.execute(_waiting(access_labels, after, count=limit + 1))
        waiting = page.mappings().all()
        rows = await _read(connection, [row["case_id"] for row in waiting])
        for case_id in (row["case_id"] for row in waiting):
            try:
                case = _to_case(rows[case_id])
            except StoredActionCaseError:
                logger.error("Stored action case is damaged case_id=%r", case_id)  # noqa: TRY400
                damaged.append(case_id)
                continue
            # A step stored between the two queries can end the wait.
            if case.status in _WAITING:
                cases.append(case)
        if len(waiting) <= limit:
            break
        after = waiting[-1]
    return ApprovalQueue(
        cases=tuple(cases[:limit]), has_more=len(cases) > limit, damaged=tuple(damaged)
    )


def _waiting(
    access_labels: Set[str], after: RowMapping | None, *, count: int
) -> Select[tuple[str, str | None]]:
    changed_at, case_id = action_cases.c.changed_at, action_cases.c.case_id
    waiting = (
        select(case_id, changed_at)
        .where(_IS_WAITING, action_cases.c.access_labels.contained_by(sorted(access_labels)))
        .order_by(changed_at, case_id)
        .limit(count)
    )
    if after is None:
        page = waiting.subquery()
    elif after["changed_at"] is None:
        page = waiting.where(changed_at.is_(None), case_id > after["case_id"]).subquery()
    else:
        time = cast(literal(after["changed_at"], Text), DateTime(timezone=True))
        # A damaged case can have no time. PostgreSQL sorts those last, and a comparison with them
        # is never true, so they need their own branch.
        page = union_all(
            waiting.where(tuple_(changed_at, case_id) > tuple_(time, after["case_id"])),
            waiting.where(changed_at.is_(None)),
        ).subquery()
    # As text, because the place to go on from can be a time that Python cannot read.
    return (
        select(page.c.case_id, cast(page.c.changed_at, Text).label("changed_at"))
        .order_by(page.c.changed_at, page.c.case_id)
        .limit(count)
    )


async def _add_steps(connection: AsyncConnection, case: ActionCase, *, first: int) -> None:
    # One by one: when someone else stored the first of them, none of the others may be added.
    for step in range(first, len(case.log) + 1):
        entry = case.log[step - 1]
        added = await connection.scalar(
            insert(action_log)
            .values(
                **entry.model_dump(mode="json", exclude={"at", "reported_at"}),
                at=entry.at,
                reported_at=entry.reported_at,
                case_id=case.case_id,
                step=step,
                status=case.model_copy(update={"log": case.log[:step]}).status,
            )
            # Waits for a transaction that is storing the same step, then stores nothing.
            .on_conflict_do_nothing()
            .returning(action_log.c.step)
        )
        if added is None:
            raise _StepTakenError


async def _load_stored(connection: AsyncConnection, case: ActionCase) -> ActionCase:
    rows = (await _read(connection, [case.case_id])).get(case.case_id)
    if rows is None:
        raise OutdatedActionCaseError(f"the action case {case.case_id!r} is not stored")
    return _to_case(rows)


async def _read(
    connection: AsyncConnection, case_ids: Collection[str]
) -> dict[str, list[RowMapping]]:
    """Return one row per step for each case, with the columns of the case repeated on each.

    One query, because two would see different moments when a step is stored in between.

    The driver refuses some stored values while it fetches the rows, which would break the read of
    every case. So JSON comes back as text, and a time that Python cannot read as None.
    """
    steps = [column for column in action_log.c if column.name != "case_id"]
    times = [column for column in (*action_cases.c, *steps) if isinstance(column.type, DateTime)]
    times_are_readable = and_(
        action_cases.c.changed_at.is_not(None),
        *(or_(time.is_(None), _is_readable(time)) for time in times),
    )
    result = await connection.execute(
        select(
            *(_fetchable(column).label(column.name) for column in action_cases.c),
            *(_fetchable(column).label(f"{_STEP}{column.name}") for column in steps),
            times_are_readable.label(_TIMES_ARE_READABLE),
        )
        .select_from(action_cases.outerjoin(action_log))
        .where(action_cases.c.case_id.in_(case_ids))
        .order_by(action_cases.c.case_id, action_log.c.step)
    )
    # The database may sort text differently from Python, but equal ids are always together.
    grouped = groupby(result.mappings(), lambda row: row["case_id"])
    return {case_id: list(rows) for case_id, rows in grouped}


def _fetchable(column: Column) -> ColumnElement:
    if isinstance(column.type, JSON):
        return cast(column, Text)
    if isinstance(column.type, DateTime):
        return case_when((_is_readable(column), column))
    return column


def _is_readable(time: Column) -> ColumnElement[bool]:
    """Whether Python has this time. Its years go from 1 to 9999."""
    return and_(
        time >= literal_column("'0001-01-01 00:00:00+00'"),
        time < literal_column("'10000-01-01 00:00:00+00'"),
    )


def _from_json(stored: str | None) -> object:
    if stored is None:
        return None
    try:
        return json.loads(stored, object_pairs_hook=_with_valid_names)
    # A whole number with too many digits, a name that is not valid text, or too many levels.
    except ValueError, RecursionError:
        pass
    raise _UnreadableJsonError("the stored JSON cannot be read")


def _with_valid_names(pairs: list[tuple[str, object]]) -> dict[str, object]:
    for name, _ in pairs:
        # Refuses half of a surrogate pair, with which the next step could not be saved. In a
        # value it is allowed, because older versions stored it in a receipt.
        name.encode()
    return dict(pairs)


def _values(row: RowMapping, table: Table, names: Iterable[str], prefix: str = "") -> dict:
    return {
        name: _from_json(row[f"{prefix}{name}"])
        if isinstance(table.c[name].type, JSON)
        else row[f"{prefix}{name}"]
        for name in names
    }


def _step_values(row: RowMapping) -> dict:
    values = _values(row, action_log, ActionLogEntry.model_fields, _STEP)
    receipt = values["receipt"]
    if isinstance(receipt, dict) and receipt.get("previous") is not None:
        # A receipt leaves out what cannot be stored, which would hide damage to a stored one.
        _JSON_OBJECT.validate_python(receipt["previous"])
    return values


def _to_case(rows: Sequence[RowMapping]) -> ActionCase:
    """Build the case and check it. Raises StoredActionCaseError when it is not possible."""
    row = rows[0]
    problem = StoredActionCaseError(f"the stored action case {row['case_id']!r} is not possible")
    # The number first: a false one can be in the billions, too many to list.
    if row["steps"] != len(rows) or any(
        step[f"{_STEP}step"] != number for number, step in enumerate(rows, start=1)
    ):
        raise problem
    if not all(step[_TIMES_ARE_READABLE] for step in rows):
        raise problem
    fields_of_case = [name for name in ActionCase.model_fields if name != "log"]
    try:
        case = ActionCase.model_validate(
            _values(row, action_cases, fields_of_case)
            | {"log": tuple(_step_values(step) for step in rows)}
        )
    except ValidationError, _UnreadableJsonError:
        case = None
    # Raised out here, because an error raised above would carry the first one with stored text.
    if case is None or not case.status == row["status"] == rows[-1][f"{_STEP}status"]:
        raise problem
    return case


def _begins_with(case: ActionCase, start: ActionCase) -> bool:
    """Whether `case` is `start` with no, one or more steps added."""
    return len(start.log) <= len(case.log) and _as_json(
        case.model_copy(update={"log": case.log[: len(start.log)]})
    ) == _as_json(start)


def _as_json(case: ActionCase) -> str:
    # Python calls 2.0 and 2 equal, and True and 1. Their JSON differs.
    values = case.model_dump(mode="json") | {"access_labels": sorted(case.access_labels)}
    return json.dumps(values, sort_keys=True)


def _outdated(case: ActionCase) -> OutdatedActionCaseError:
    return OutdatedActionCaseError(
        f"the action case {case.case_id!r} changed since it was loaded, so load it again"
    )
