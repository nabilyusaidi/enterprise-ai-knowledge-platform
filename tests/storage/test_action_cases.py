import asyncio
import logging
import tracemalloc
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta

import pytest
from app_rights import app_rights
from attached_errors import text_of_error_and_attached
from pydantic import BaseModel
from sqlalchemy import JSON, Connection, DateTime, event, insert, text
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.core import (
    ActionCase,
    ActionEvent,
    ActionLimitError,
    ActionReceipt,
    ActionSpec,
    ActionStateError,
    ActionStatus,
    ApprovalMode,
    Record,
    RecordEvidence,
    SourceRef,
    UnexpectedResultError,
)
from knowledge_platform.core.action_limits import (
    MAX_CASE_BYTES,
    MAX_CASE_ID_BYTES,
    MAX_COMMENT_LENGTH,
    MAX_PREVIOUS_BYTES,
    MAX_STEPS,
    stored_bytes,
)
from knowledge_platform.core.json_data import MAX_DEPTH
from knowledge_platform.storage import (
    ActionCaseExistsError,
    DatabaseSettings,
    OutdatedActionCaseError,
    StoredActionCaseError,
    add_action_case,
    create_database_engine,
    load_action_case,
    load_approval_queue,
    save_action_case,
)
from knowledge_platform.storage.action_cases import (
    _from_json,
    _UnreadableJsonError,
    action_cases,
    action_log,
)
from knowledge_platform.storage.migrate import migrate

pytestmark = pytest.mark.anyio

NOW = datetime(2026, 12, 29, 3, 0, 0, 123456, tzinfo=UTC)
LATER = NOW + timedelta(minutes=5)
SOC = frozenset({"soc"})
WAIT_SECONDS = 5
# The key of the first command of the case that most tests use.
KEY = "case-1:1"


class TicketInput(BaseModel):
    subject: str
    weight: float = 1.0
    parts: dict[str, list[int]] = {}


CREATE_TICKET = ActionSpec(
    name="create_ticket", source="tickets", description="Opens a ticket", input_type=TicketInput
)
SET_SUBJECT = ActionSpec(
    name="set_subject",
    source="tickets",
    description="Changes a ticket",
    input_type=TicketInput,
    approval=ApprovalMode.REVIEW_AFTER,
    only_edits_a_record=True,
    easy_to_undo=True,
)
RECEIPT = ActionReceipt(
    ref=SourceRef(source="tickets", instance="lab", source_id="42"),
    already_done=False,
    # A source can send a character that a text column refuses and a JSON column does not.
    previous={"subject": "old \x00", "name \x00": "é😀", "tags": ["a", None]},
)


def new_case(
    case_id: str = "case-1",
    *,
    spec: ActionSpec = CREATE_TICKET,
    labels: tuple[str, ...] = ("soc",),
    at: datetime = NOW,
    clock: Callable[[], datetime] = lambda: LATER,
    subject: str = "SSH attack",
) -> ActionCase:
    return spec.propose(
        case_id=case_id,
        instance="lab",
        arguments={"subject": subject, "weight": 1e16, "parts": {"b": [2, 1], "a": []}},
        reason="Login succeeded after failures",
        evidence=tuple(
            RecordEvidence(
                record=Record(
                    ref=SourceRef(source="wazuh", instance="lab", source_id=f"alert-{label}"),
                    kind="alert",
                    title="SSH brute force",
                    access_label=label,
                    occurred_at=None,
                )
            )
            for label in labels
        ),
        at=at,
        clock=clock,
    )


async def store(engine: AsyncEngine, *cases: ActionCase) -> None:
    async with engine.begin() as connection:
        for case in cases:
            await add_action_case(connection, case)


async def load(engine: AsyncEngine, case_id: str = "case-1") -> ActionCase | None:
    async with engine.connect() as connection:
        return await load_action_case(connection, case_id, SOC)


async def test_a_new_case_reads_back_unchanged(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)

    found = await load(app_engine)

    assert found == case
    # Equality treats 1e16 and 10**16 as the same value.
    assert found is not None
    assert repr(found.log[0].arguments) == repr(case.log[0].arguments)


async def test_a_long_history_reads_back_unchanged(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    steps = [
        lambda case: case.correct(
            CREATE_TICKET, person="maria", at=LATER, arguments={"subject": "New"}, comment="Typo"
        ),
        lambda case: case.start(at=LATER),
        lambda case: case.failed(key="case-1:2", at=LATER, comment="Timeout"),
        lambda case: case.start(at=LATER),
        lambda case: case.done(RECEIPT, key="case-1:2", at=LATER - timedelta(seconds=1)),
    ]
    for step in steps:
        case = step(case)
        async with app_engine.begin() as connection:
            await save_action_case(connection, case)

        assert await load(app_engine) == case

    assert case.status is ActionStatus.FINISHED


@pytest.mark.parametrize("early", [timedelta(seconds=1), timedelta(minutes=5)])
async def test_an_early_result_reads_back_with_both_times(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, early: timedelta
) -> None:
    case = new_case(spec=SET_SUBJECT, at=LATER).done(RECEIPT, key=KEY, at=LATER - early)
    await store(app_engine, case)

    assert await load(app_engine) == case
    async with owner_engine.connect() as connection:
        times = await connection.execute(
            text("SELECT at, reported_at FROM action_log ORDER BY step")
        )
        assert [tuple(row) for row in times] == [(LATER, None), (LATER, LATER - early)]
        assert await connection.scalar(text("SELECT changed_at FROM action_cases")) == LATER


async def test_an_early_failure_reads_back_with_both_times(app_engine: AsyncEngine) -> None:
    approved = new_case().approve(person="maria", at=LATER)
    await store(app_engine, approved)
    failed = approved.failed(key=KEY, at=NOW, comment="Timeout")
    async with app_engine.begin() as connection:
        await save_action_case(connection, failed)

    found = await load(app_engine)

    assert found == failed
    assert found is not None
    assert (found.log[-1].at, found.log[-1].reported_at) == (LATER, NOW)


@pytest.mark.parametrize("early", [timedelta(0), timedelta(seconds=1)])
async def test_a_result_delivered_again_is_recognised_in_a_stored_case(
    app_engine: AsyncEngine, early: timedelta
) -> None:
    corrected = (
        new_case(spec=SET_SUBJECT)
        .done(RECEIPT, key=KEY, at=NOW - early)
        .correct(
            SET_SUBJECT,
            person="maria",
            at=NOW + timedelta(minutes=2),
            arguments={"subject": "New"},
        )
    )
    await store(app_engine, corrected)
    found = await load(app_engine)

    assert found is not None
    with pytest.raises(ActionStateError, match="already in the log"):
        found.done(RECEIPT, key=KEY, at=NOW - early)


async def test_saving_the_same_early_result_again_changes_nothing(app_engine: AsyncEngine) -> None:
    approved = new_case().approve(person="maria", at=LATER)
    await store(app_engine, approved)

    for _ in range(2):
        # Worked out again each time, as by a worker that did not hear the first save succeed.
        ran = approved.done(RECEIPT, key=KEY, at=NOW)
        async with app_engine.begin() as connection:
            await save_action_case(connection, ran)

    assert await load(app_engine) == ran


async def test_the_same_early_result_twice_at_the_same_moment_counts_once(
    app_engine: AsyncEngine,
) -> None:
    approved = new_case().approve(person="maria", at=LATER)
    await store(app_engine, approved)
    ran = approved.done(RECEIPT, key=KEY, at=NOW)

    await _decide_at_the_same_moment(app_engine, ran, ran, first_commits=True)

    assert await load(app_engine) == ran


async def test_results_with_another_reported_time_are_different(app_engine: AsyncEngine) -> None:
    approved = new_case().approve(person="maria", at=LATER)
    await store(app_engine, approved.done(RECEIPT, key=KEY, at=NOW))

    async with app_engine.connect() as connection:
        with pytest.raises(OutdatedActionCaseError):
            await save_action_case(
                connection, approved.done(RECEIPT, key=KEY, at=NOW + timedelta(seconds=1))
            )


async def test_a_stored_case_loads_after_the_clock_was_set_back(app_engine: AsyncEngine) -> None:
    future = datetime.now(UTC) + timedelta(days=365)
    case = new_case(at=future, clock=lambda: future)
    await store(app_engine, case)

    assert await load(app_engine) == case
    async with app_engine.connect() as connection:
        assert (await load_approval_queue(connection, SOC, limit=10)).cases == (case,)


async def test_a_case_from_before_the_reported_time_still_loads(
    empty_database: DatabaseSettings,
) -> None:
    # A migration starts an event loop of its own, so it cannot run inside this one.
    await asyncio.to_thread(migrate, empty_database, revision="0010")
    case = new_case().approve(person="maria", at=LATER).done(RECEIPT, key=KEY, at=LATER)
    engine = create_database_engine(empty_database)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                insert(action_cases).values(
                    **case.model_dump(mode="json", exclude={"log", "access_labels"}),
                    access_labels=sorted(case.access_labels),
                )
            )
            for step, entry in enumerate(case.log, start=1):
                await connection.execute(
                    insert(action_log).values(
                        **entry.model_dump(mode="json", exclude={"at", "reported_at"}),
                        at=entry.at,
                        case_id=case.case_id,
                        step=step,
                        status=case.model_copy(update={"log": case.log[:step]}).status,
                    )
                )

        await asyncio.to_thread(migrate, empty_database)

        assert await load(engine) == case
    finally:
        await engine.dispose()


async def test_several_steps_can_be_saved_together(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    case = case.approve(person="maria", at=LATER).done(RECEIPT, key=KEY, at=LATER)

    async with app_engine.begin() as connection:
        await save_action_case(connection, case)

    assert await load(app_engine) == case


async def test_a_case_id_is_used_once(app_engine: AsyncEngine) -> None:
    first = new_case()
    await store(app_engine, first)

    with pytest.raises(ActionCaseExistsError, match="case-1"):
        await store(app_engine, new_case(subject="Other"))

    assert await load(app_engine) == first


async def test_nothing_is_stored_without_a_commit(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        await add_action_case(connection, new_case())
        await connection.rollback()

    assert await load(app_engine) is None


async def test_the_second_decision_is_refused(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    approved = case.approve(person="maria", at=LATER)
    async with app_engine.begin() as connection:
        await save_action_case(connection, approved)

    async with app_engine.connect() as connection:
        with pytest.raises(OutdatedActionCaseError, match="case-1"):
            await save_action_case(connection, case.reject(person="ali", at=LATER))
        # The error did not break the transaction, and stored nothing.
        await connection.commit()

    assert await load(app_engine) == approved


async def _wait_until_blocked(engine: AsyncEngine) -> None:
    async with engine.connect() as connection, asyncio.timeout(WAIT_SECONDS):
        # Another connection holds the lock, so only the server can tell.
        while not await connection.scalar(  # noqa: ASYNC110
            text(
                "SELECT count(*) FROM pg_locks WHERE NOT granted AND pid IN"
                " (SELECT pid FROM pg_stat_activity WHERE datname = current_database())"
            )
        ):
            await asyncio.sleep(0.01)


async def _decide_at_the_same_moment(
    engine: AsyncEngine, first: ActionCase, second: ActionCase, *, first_commits: bool
) -> None:
    async def save_second(connection: AsyncConnection) -> None:
        await save_action_case(connection, second)
        await connection.commit()

    async with engine.connect() as one, engine.connect() as two:
        await save_action_case(one, first)
        waiting = asyncio.create_task(save_second(two))
        try:
            await _wait_until_blocked(engine)
        finally:
            await (one.commit() if first_commits else one.rollback())
            async with asyncio.timeout(WAIT_SECONDS):
                await waiting


async def test_two_decisions_at_the_same_moment(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    approved = case.approve(person="maria", at=LATER)
    # Two steps, so a second one that slipped through would show.
    rejected = case.approve(person="ali", at=LATER).reject(person="ali", at=LATER)

    with pytest.raises(OutdatedActionCaseError):
        await _decide_at_the_same_moment(app_engine, approved, rejected, first_commits=True)

    assert await load(app_engine) == approved


async def test_the_second_decision_counts_when_the_first_is_undone(
    app_engine: AsyncEngine,
) -> None:
    case = new_case()
    await store(app_engine, case)
    rejected = case.reject(person="ali", at=LATER)

    await _decide_at_the_same_moment(
        app_engine, case.approve(person="maria", at=LATER), rejected, first_commits=False
    )

    assert await load(app_engine) == rejected


async def test_saving_the_same_steps_again_changes_nothing(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    approved = case.approve(person="maria", at=LATER)

    for _ in range(2):
        async with app_engine.begin() as connection:
            await save_action_case(connection, approved)

    assert await load(app_engine) == approved


async def test_the_same_save_twice_at_the_same_moment_counts_once(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    approved = case.approve(person="maria", at=LATER)

    await _decide_at_the_same_moment(app_engine, approved, approved, first_commits=True)

    assert await load(app_engine) == approved


async def test_a_retry_counts_as_saved_after_a_later_step(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    approved = case.approve(person="maria", at=LATER)
    finished = approved.done(RECEIPT, key=KEY, at=LATER)

    for version in (approved, finished, approved):
        async with app_engine.begin() as connection:
            await save_action_case(connection, version)

    assert await load(app_engine) == finished


@pytest.mark.parametrize(("stored", "given"), [(2, 2.0), (1, True), (0.0, -0.0)])
async def test_values_that_only_python_calls_equal_are_different(
    app_engine: AsyncEngine, stored: object, given: object
) -> None:
    def ran(value: object) -> ActionCase:
        receipt = RECEIPT.model_copy(update={"previous": {"value": value}})
        return new_case(spec=SET_SUBJECT).done(receipt, key=KEY, at=LATER)

    await store(app_engine, ran(stored))

    async with app_engine.connect() as connection:
        with pytest.raises(OutdatedActionCaseError):
            await save_action_case(connection, ran(given).approve(person="maria", at=LATER))


async def test_a_case_with_another_past_is_refused(app_engine: AsyncEngine) -> None:
    case = new_case()
    await store(app_engine, case)
    others = [
        new_case(subject="Other").approve(person="maria", at=LATER),
        case.model_copy(update={"reason": "Another reason"}),
        case.model_copy(update={"access_labels": {"public"}}),
    ]

    for other in others:
        async with app_engine.connect() as connection:
            with pytest.raises(OutdatedActionCaseError):
                await save_action_case(connection, other)


async def test_a_case_that_is_not_stored_cannot_be_saved(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(OutdatedActionCaseError, match="not stored"):
            await save_action_case(connection, new_case())


@pytest.mark.parametrize("table", ["action_cases", "action_log"])
@pytest.mark.parametrize(
    "statement",
    ["UPDATE {} SET case_id = 'x'", "DELETE FROM {}", "TRUNCATE {} CASCADE"],
)
async def test_the_app_account_can_only_add(
    app_engine: AsyncEngine, table: str, statement: str
) -> None:
    await store(app_engine, new_case())

    async with app_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as caught:
            await connection.execute(text(statement.format(table)))

    assert type(caught.value.orig).__name__ == "InsufficientPrivilege"


async def test_the_app_account_has_exactly_these_rights(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        on_cases = await app_rights(connection, "action_cases")
        on_log = await app_rights(connection, "action_log")
        may_run_the_trigger = await connection.scalar(
            text(
                "SELECT has_function_privilege('public', 'copy_step_to_action_case()', 'EXECUTE')"
                " OR has_function_privilege('copy_step_to_action_case()', 'EXECUTE')"
            )
        )

    assert on_cases == {
        "SELECT",
        "INSERT (case_id)",
        "INSERT (source)",
        "INSERT (instance)",
        "INSERT (action)",
        "INSERT (approval)",
        "INSERT (reason)",
        "INSERT (citations)",
        "INSERT (access_labels)",
    }
    assert on_log == {"SELECT", "INSERT"}
    assert not may_run_the_trigger


@pytest.mark.parametrize("time", ["infinity", "-infinity"])
async def test_an_infinite_time_is_refused(app_engine: AsyncEngine, time: str) -> None:
    await store(app_engine, new_case())

    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError, match="real_time"):
            await connection.execute(
                text(
                    "INSERT INTO action_log (case_id, step, event, at, comment, status)"
                    " VALUES ('case-1', 2, 'approved', CAST(CAST(:time AS text) AS timestamptz),"
                    " '', 'waiting_for_approval')"
                ),
                {"time": time},
            )


# Python cannot read such a time, so the case would count as damaged.
@pytest.mark.parametrize("time", ["infinity", "-infinity", "0001-01-01 BC", "2026-12-29 03:00+00"])
async def test_a_reported_time_that_is_not_before_the_step_or_unreadable_is_refused(
    app_engine: AsyncEngine, time: str
) -> None:
    await store(app_engine, new_case())

    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError, match="reported_time"):
            await connection.execute(
                text(
                    "INSERT INTO action_log (case_id, step, event, at, reported_at, comment,"
                    " status) VALUES ('case-1', 2, 'failed', '2026-12-29 03:00+00',"
                    " CAST(CAST(:time AS text) AS timestamptz), '', 'ready')"
                ),
                {"time": time},
            )


async def test_a_step_cannot_be_left_out(app_engine: AsyncEngine) -> None:
    await store(app_engine, new_case())

    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError, match="does not follow"):
            await connection.execute(
                text(
                    "INSERT INTO action_log (case_id, step, event, at, comment, status)"
                    " VALUES ('case-1', 3, 'failed', now(), '', 'ready')"
                )
            )


async def test_a_case_without_a_label_is_refused(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(IntegrityError, match="has_access_label"):
            await connection.execute(
                text(
                    "INSERT INTO action_cases (case_id, source, instance, action, approval,"
                    " reason, citations, access_labels) VALUES"
                    " ('x', 's', 'i', 'a', 'approve_before', 'r', '[]', '{}')"
                )
            )


@pytest.mark.parametrize(
    ("labels", "visible"),
    [
        (set(), False),
        ({"soc"}, False),
        ({"soc", "other"}, False),
        ({"soc", "hr"}, True),
        ({"soc", "hr", "other"}, True),
    ],
)
async def test_a_person_needs_every_label(
    app_engine: AsyncEngine, labels: set[str], visible: bool
) -> None:
    case = new_case(labels=("soc", "hr"))
    await store(app_engine, case)

    async with app_engine.connect() as connection:
        found = await load_action_case(connection, "case-1", labels)
        queue = await load_approval_queue(connection, labels, limit=10)

    assert found == (case if visible else None)
    assert queue.cases == ((case,) if visible else ())
    # A hidden case does not show in any other way either.
    assert not queue.has_more


async def test_a_hidden_case_does_not_use_up_the_limit(app_engine: AsyncEngine) -> None:
    visible = new_case("visible", at=LATER)
    await store(app_engine, new_case("hidden", labels=("hr",)), visible)

    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=1)

    assert queue.cases == (visible,)
    assert not queue.has_more


async def test_the_queue_holds_only_cases_that_wait_for_a_person(app_engine: AsyncEngine) -> None:
    proposed = new_case("proposed")
    ran = new_case("ran", spec=SET_SUBJECT).done(RECEIPT, key="ran:1", at=LATER)
    others = [
        new_case("ready", spec=SET_SUBJECT),
        new_case("failed", spec=SET_SUBJECT).failed(key="failed:1", at=LATER, comment="Timeout"),
        new_case("approved").approve(person="maria", at=LATER),
        new_case("rejected").reject(person="maria", at=LATER),
        new_case("finished")
        .approve(person="maria", at=LATER)
        .done(RECEIPT, key="finished:1", at=LATER),
        new_case("reviewed", spec=SET_SUBJECT)
        .done(RECEIPT, key="reviewed:1", at=LATER)
        .approve(person="maria", at=LATER),
    ]
    await store(app_engine, *others, ran, proposed)

    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=10)

    assert queue.cases == (proposed, ran)


async def test_the_queue_has_a_fixed_order_and_a_limit(app_engine: AsyncEngine) -> None:
    newest = new_case("a", at=LATER)
    same_time = [new_case("c"), new_case("b")]
    await store(app_engine, newest, *same_time)

    async with app_engine.connect() as connection:
        full = await load_approval_queue(connection, SOC, limit=3)
        cut = await load_approval_queue(connection, SOC, limit=2)

    assert [case.case_id for case in full.cases] == ["b", "c", "a"]
    assert not full.has_more
    assert [case.case_id for case in cut.cases] == ["b", "c"]
    assert cut.has_more


async def test_a_decided_case_does_not_use_up_the_limit(app_engine: AsyncEngine) -> None:
    decided = new_case("decided").approve(person="maria", at=LATER)
    waiting = new_case("waiting", at=LATER)
    await store(app_engine, decided, waiting)

    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=1)

    assert queue.cases == (waiting,)
    assert not queue.has_more


@pytest.mark.parametrize("limit", [0, 101])
async def test_the_queue_limit_has_bounds(app_engine: AsyncEngine, limit: int) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(ValueError, match="1 to 100"):
            await load_approval_queue(connection, SOC, limit=limit)


@pytest.mark.parametrize(
    "damage",
    [
        "UPDATE action_log SET status = 'waiting_for_review'",
        "UPDATE action_log SET event = 'done'",
        "UPDATE action_log SET event = 'rejected', person = 'ali', arguments = NULL",
        "UPDATE action_log SET step = 2",
        "UPDATE action_cases SET approval = 'review_after'",
        "UPDATE action_cases SET status = 'finished'",
        "UPDATE action_cases SET steps = 2",
        "DELETE FROM action_log",
    ],
)
async def test_an_impossible_stored_case_is_noticed(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, damage: str
) -> None:
    case = new_case(subject="secret text")
    await store(app_engine, case)
    async with owner_engine.begin() as connection:
        await connection.execute(text(damage))

    with pytest.raises(StoredActionCaseError, match="case-1") as caught:
        await load(app_engine)

    _assert_nothing_stored_is_attached(caught.value, case)


async def test_damage_found_after_losing_a_race_is_reported_without_stored_text(
    app_engine: AsyncEngine,
) -> None:
    case = new_case(subject="secret text")
    await store(app_engine, case)
    approved = case.approve(person="maria", at=LATER)

    async def save(connection: AsyncConnection) -> None:
        await save_action_case(connection, approved)

    async with app_engine.connect() as one, app_engine.connect() as two:
        await one.execute(
            text(
                "INSERT INTO action_log (case_id, step, event, at, comment, status)"
                " VALUES ('case-1', 2, 'done', now(), '', 'finished')"
            )
        )
        waiting = asyncio.create_task(save(two))
        try:
            await _wait_until_blocked(app_engine)
        finally:
            await one.commit()
        with pytest.raises(StoredActionCaseError, match="case-1") as caught:
            async with asyncio.timeout(WAIT_SECONDS):
                await waiting

    _assert_nothing_stored_is_attached(caught.value, case)


def _assert_nothing_stored_is_attached(error: StoredActionCaseError, case: ActionCase) -> None:
    found = text_of_error_and_attached(error)
    assert "secret text" not in found
    assert case.reason not in found
    assert error.__cause__ is None
    assert error.__context__ is None


@pytest.mark.parametrize("limit", [1, 2, 10])
async def test_a_damaged_case_does_not_hold_up_the_queue(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    limit: int,
) -> None:
    broken = [new_case(f"broken-{number}", subject="secret text") for number in range(3)]
    good = [new_case("good-1", at=LATER), new_case("good-2", at=LATER)]
    await store(app_engine, *broken, *good)
    async with owner_engine.begin() as connection:
        await connection.execute(
            text("UPDATE action_log SET event = 'done' WHERE case_id LIKE 'broken%'")
        )

    with caplog.at_level(logging.ERROR):
        async with app_engine.connect() as connection:
            queue = await load_approval_queue(connection, SOC, limit=limit)

    assert queue.cases == tuple(good[:limit])
    assert queue.has_more == (limit < len(good))
    assert queue.damaged == ("broken-0", "broken-1", "broken-2")
    assert [record.getMessage() for record in caplog.records] == [
        f"Stored action case is damaged case_id='broken-{number}'" for number in range(3)
    ]
    assert "secret text" not in caplog.text


async def test_a_damaged_case_is_named_only_to_a_person_with_its_labels(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    await store(app_engine, new_case(labels=("hr",)))
    async with owner_engine.begin() as connection:
        await connection.execute(text("UPDATE action_log SET event = 'done'"))

    async with app_engine.connect() as connection:
        assert (await load_approval_queue(connection, SOC, limit=10)).damaged == ()


# JSON that PostgreSQL stores and Python cannot use. Each holds "secret text" where it can.
UNREADABLE_JSON = {
    "half a surrogate pair in a name": r'{"secret text \ud800": 1}',
    "half a surrogate pair in an inner name": r'{"a": [{"secret text \ud800": 1}]}',
    "a number of 4301 digits": '{"secret text": 1' + "0" * 4300 + "}",
    "nested 10000 levels deep": '{"secret text":' * 10_000 + "1" + "}" * 10_000,
}
# Each column for such JSON, in the rows of `reviewable_case`, and what is stored around it.
JSON_COLUMNS = {
    "arguments": (
        "UPDATE action_log SET arguments = CAST(:value AS json)"
        " WHERE case_id = :case_id AND step = 1",
        "VALUE",
    ),
    "receipt": (
        "UPDATE action_log SET receipt = CAST(:value AS json)"
        " WHERE case_id = :case_id AND step = 2",
        '{"ref": {"source": "tickets", "instance": "lab", "source_id": "42"},'
        ' "already_done": false, "previous": VALUE}',
    ),
    "citations": (
        "UPDATE action_cases SET citations = CAST(:value AS json) WHERE case_id = :case_id",
        '[{"ref": {"source": "runbooks", "instance": "repo", "source_id": "soc.md"},'
        ' "passage": VALUE}]',
    ),
}
TOO_LATE = ("10000-01-01 00:00+00", "294276-12-31 23:59:59.999999+00")
TOO_EARLY = ("0001-12-31 23:59:59.999999+00 BC", "4714-11-24 00:00+00 BC")
SET_CHANGED_AT = (
    "UPDATE action_cases SET changed_at = CAST(CAST(:value AS text) AS timestamptz)"
    " WHERE case_id = :case_id"
)
SET_FIRST_TIME = (
    "UPDATE action_log SET at = CAST(CAST(:value AS text) AS timestamptz)"
    " WHERE case_id = :case_id AND step = 1"
)
SET_LAST_TIME = SET_FIRST_TIME.replace("step = 1", "step = 2")
SET_REPORTED_TIME = SET_LAST_TIME.replace("SET at", "SET reported_at")
UNREADABLE = [
    *(
        pytest.param(statement, around.replace("VALUE", value), id=f"{column}: {name}")
        for column, (statement, around) in JSON_COLUMNS.items()
        for name, value in UNREADABLE_JSON.items()
    ),
    *(
        pytest.param(statement, value, id=f"{column}: {value}")
        for column, statement, values in (
            ("first time", SET_FIRST_TIME, (*TOO_EARLY, *TOO_LATE)),
            # A rule of the table keeps this one after the reported time, so it cannot be early.
            ("last time", SET_LAST_TIME, TOO_LATE),
            (
                "changed_at",
                SET_CHANGED_AT,
                (*TOO_EARLY, *TOO_LATE, "infinity", "-infinity", None),
            ),
        )
        for value in values
    ),
]


def test_every_column_that_can_hold_unreadable_data_is_damaged_in_a_test() -> None:
    found = {
        column.name
        for table in (action_cases, action_log)
        for column in table.c
        if isinstance(column.type, JSON | DateTime)
    }

    assert found == {*JSON_COLUMNS, "at", "changed_at", "reported_at"}


def reviewable_case(case_id: str = "case-1") -> ActionCase:
    """A waiting case with a value in every column that can hold unreadable data."""
    return new_case(case_id, spec=SET_SUBJECT, at=LATER).done(RECEIPT, key=f"{case_id}:1", at=NOW)


async def damage_case(
    owner_engine: AsyncEngine, statement: str, value: str | None, case_id: str = "case-1"
) -> None:
    async with owner_engine.begin() as connection:
        changed = await connection.execute(text(statement), {"value": value, "case_id": case_id})
        assert changed.rowcount == 1


async def _assert_only_this_case_is_damaged(
    engine: AsyncEngine, damaged: ActionCase, good: ActionCase, caplog: pytest.LogCaptureFixture
) -> None:
    async with engine.connect() as connection:
        with pytest.raises(StoredActionCaseError, match=damaged.case_id) as loaded:
            await load_action_case(connection, damaged.case_id, SOC)
        with pytest.raises(StoredActionCaseError, match=damaged.case_id) as saved:
            await save_action_case(connection, damaged.approve(person="maria", at=LATER))
        with caplog.at_level(logging.DEBUG, logger="knowledge_platform"):
            queue = await load_approval_queue(connection, SOC, limit=10)

    for caught in (loaded, saved):
        _assert_nothing_stored_is_attached(caught.value, damaged)
        assert str(caught.value) == f"the stored action case {damaged.case_id!r} is not possible"
    assert queue.cases == (good,)
    assert queue.damaged == (damaged.case_id,)
    assert not queue.has_more
    assert [
        (record.getMessage(), record.exc_info)
        for record in caplog.records
        if record.name.startswith("knowledge_platform")
    ] == [(f"Stored action case is damaged case_id={damaged.case_id!r}", None)]


@pytest.mark.parametrize(("statement", "value"), UNREADABLE)
async def test_a_value_that_python_cannot_read_damages_only_its_own_case(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    statement: str,
    value: str | None,
) -> None:
    damaged, good = reviewable_case(), reviewable_case("good")
    await store(app_engine, damaged, good)
    await damage_case(owner_engine, statement, value)

    await _assert_only_this_case_is_damaged(app_engine, damaged, good, caplog)


@pytest.mark.parametrize("value", [*TOO_EARLY, *TOO_LATE, "infinity", "-infinity"])
async def test_a_reported_time_that_python_cannot_read_damages_only_its_own_case(
    own_database: DatabaseSettings, caplog: pytest.LogCaptureFixture, value: str
) -> None:
    engine = create_database_engine(own_database)
    try:
        async with engine.begin() as connection:
            # Without this rule the reported time can be the only damaged value.
            await connection.execute(
                text(
                    "ALTER TABLE action_log DROP CONSTRAINT IF EXISTS ck_action_log_reported_time"
                )
            )
            await connection.execute(text("TRUNCATE action_cases CASCADE"))
        damaged, good = reviewable_case(), reviewable_case("good")
        await store(engine, damaged, good)
        await damage_case(engine, SET_REPORTED_TIME, value)

        await _assert_only_this_case_is_damaged(engine, damaged, good, caplog)
    finally:
        await engine.dispose()


async def test_a_false_number_of_steps_uses_no_memory_and_damages_only_its_own_case(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    damaged, good = reviewable_case(), reviewable_case("good")
    await store(app_engine, damaged, good)
    # Large enough to measure. The column takes up to 2147483647, which could stop the machine if
    # the number of steps ever decided the use of memory again.
    await damage_case(
        owner_engine,
        "UPDATE action_cases SET steps = CAST(:value AS integer) WHERE case_id = :case_id",
        "2000000",
    )

    tracemalloc.start()
    try:
        await _assert_only_this_case_is_damaged(app_engine, damaged, good, caplog)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak_bytes < 10_000_000


def test_json_nested_deeper_than_python_can_read_is_an_ordinary_refusal() -> None:
    # Deeper than PostgreSQL accepts with its default settings.
    with pytest.raises(_UnreadableJsonError):
        _from_json("[" * 1_000_000 + "]" * 1_000_000)


@pytest.mark.parametrize(
    "at", [datetime.min.replace(tzinfo=UTC), datetime.max.replace(tzinfo=UTC)]
)
async def test_the_first_and_the_last_time_that_python_can_read_are_not_damaged(
    app_engine: AsyncEngine, at: datetime
) -> None:
    case = new_case(at=at, clock=lambda: at)
    await store(app_engine, case)

    assert await load(app_engine) == case
    async with app_engine.connect() as connection:
        assert (await load_approval_queue(connection, SOC, limit=10)).cases == (case,)


async def test_a_number_of_4300_digits_is_not_damaged(app_engine: AsyncEngine) -> None:
    receipt = RECEIPT.model_copy(update={"previous": {"value": 10**4299}})
    case = new_case(spec=SET_SUBJECT).done(receipt, key=KEY, at=LATER)
    await store(app_engine, case)

    assert await load(app_engine) == case


@contextmanager
def _count_queries(engine: AsyncEngine) -> Iterator[list[str]]:
    queries: list[str] = []

    def remember(_connection: Connection, _cursor: object, statement: str, *_: object) -> None:
        queries.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", remember)
    try:
        yield queries
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", remember)


async def test_a_queue_without_damage_takes_two_queries(app_engine: AsyncEngine) -> None:
    cases = [new_case(f"case-{number}") for number in range(5)]
    await store(app_engine, *cases)

    for limit in (3, 5):
        with _count_queries(app_engine) as queries:
            async with app_engine.connect() as connection:
                queue = await load_approval_queue(connection, SOC, limit=limit)

        assert queue.cases == tuple(cases[:limit])
        assert len(queries) == 2


@pytest.mark.parametrize("limit", [1, 2, 3, 100])
@pytest.mark.parametrize(
    "times",
    [
        # Sorted before the good cases.
        ("-infinity", *TOO_EARLY),
        # Equal times are sorted by id, across pages too.
        (TOO_EARLY[0],),
        # Sorted after them, those without a time last.
        (*TOO_LATE, "infinity", None),
        ("-infinity", *TOO_EARLY, *TOO_LATE, "infinity", None),
    ],
    ids=["early", "one early time", "late", "early and late"],
)
async def test_the_queue_goes_on_after_a_page_that_ends_with_a_damaged_time(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, times: tuple[str | None, ...], limit: int
) -> None:
    good = [new_case(f"good-{number:03}") for number in range(limit)]
    # More than one page, which holds one case more than the limit.
    damaged = [new_case(f"damaged-{number:03}") for number in range(2 * limit + 5)]
    await store(app_engine, *good, *damaged)
    async with owner_engine.begin() as connection:
        await connection.execute(
            text(SET_CHANGED_AT),
            [
                {"case_id": case.case_id, "value": times[number % len(times)]}
                for number, case in enumerate(damaged)
            ],
        )

    async with app_engine.connect() as connection:
        async with asyncio.timeout(WAIT_SECONDS):
            queue = await load_approval_queue(connection, SOC, limit=limit)

    assert queue.cases == tuple(good)
    assert not queue.has_more
    assert sorted(queue.damaged) == [case.case_id for case in damaged]


async def _load_one(connection: AsyncConnection) -> object:
    return await load_action_case(connection, "case-1", SOC)


async def _load_queue(connection: AsyncConnection) -> object:
    return await load_approval_queue(connection, SOC, limit=10)


@pytest.mark.parametrize("read", [_load_one, _load_queue])
@pytest.mark.parametrize(
    ("end", "expected"),
    [
        ("pg_cancel_backend", "QueryCanceled"),
        ("pg_terminate_backend", "AdminShutdown"),
    ],
)
async def test_a_database_that_stops_answering_is_not_a_damaged_case(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    read: Callable[[AsyncConnection], Awaitable[object]],
    end: str,
    expected: str,
) -> None:
    await store(app_engine, new_case())
    await damage_case(
        owner_engine,
        JSON_COLUMNS["arguments"][0],
        UNREADABLE_JSON["half a surrogate pair in a name"],
    )

    async with (
        owner_engine.connect() as owner,
        app_engine.connect() as reader,
        app_engine.connect() as other,
    ):
        reader_id = await reader.scalar(text("SELECT pg_backend_pid()"))
        # Only the log, so the read stops halfway: at the query that fetches the rows of a case.
        await owner.execute(text("LOCK TABLE action_log"))
        waiting = asyncio.create_task(read(reader))
        await _wait_until_blocked(app_engine)
        await other.execute(text(f"SELECT {end}(:id)"), {"id": reader_id})
        with pytest.raises(OperationalError) as caught:
            async with asyncio.timeout(WAIT_SECONDS):
                await waiting

    assert type(caught.value.orig).__name__ == expected
    assert "damaged" not in caplog.text


@pytest.mark.parametrize("read", [_load_one, _load_queue])
async def test_a_refused_right_is_not_a_damaged_case(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    read: Callable[[AsyncConnection], Awaitable[object]],
) -> None:
    await store(app_engine, new_case())
    await damage_case(
        owner_engine,
        JSON_COLUMNS["arguments"][0],
        UNREADABLE_JSON["half a surrogate pair in a name"],
    )
    async with owner_engine.begin() as owner:
        await owner.execute(text("REVOKE SELECT ON action_log FROM knowledge_app"))
    try:
        async with app_engine.connect() as connection:
            with pytest.raises(ProgrammingError) as caught:
                await read(connection)
    finally:
        async with owner_engine.begin() as owner:
            await owner.execute(text("GRANT SELECT ON action_log TO knowledge_app"))

    assert type(caught.value.orig).__name__ == "InsufficientPrivilege"
    assert "damaged" not in caplog.text


@pytest.mark.parametrize("passage", ["null", "2"])
async def test_a_case_that_an_older_version_stored_still_loads_and_goes_on(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, passage: str
) -> None:
    """Older versions cited a passage of a document by its number. Every citation has the name."""
    statement, around = JSON_COLUMNS["citations"]
    await store(app_engine, new_case())
    await damage_case(owner_engine, statement, around.replace("VALUE", passage))

    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=10)
    loaded = await load(app_engine)
    assert loaded is not None
    async with app_engine.begin() as connection:
        await save_action_case(connection, loaded.approve(person="maria", at=LATER))

    assert list(queue.cases) == [loaded]
    assert [item.ref.source for item in loaded.citations] == ["runbooks"]
    approved = await load(app_engine)
    assert approved is not None
    assert approved.status is ActionStatus.READY


def _scans(node: dict) -> list[tuple[str | None, float]]:
    """The index and the number of rows read, for each time the plan reads a table."""
    below = [found for child in node.get("Plans", []) for found in _scans(child)]
    if "Relation Name" not in node:
        return below
    read = node["Actual Rows"] + node.get("Rows Removed by Filter", 0)
    return [(node.get("Index Name"), read), *below]


async def test_a_later_page_does_not_read_the_earlier_ones_again(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    async with owner_engine.begin() as connection:
        # Cases without steps are damaged, so the queue needs all of their pages.
        await connection.execute(
            text(
                """
                INSERT INTO action_cases
                SELECT 'damaged-' || number, 'tickets', 'lab', 'create_ticket', 'approve_before',
                       'r', '[]', '{soc}', 1, 'waiting_for_approval',
                       now() + number * interval '1 second'
                FROM generate_series(1, 2000) AS number
                """
            )
        )
    async with owner_engine.connect() as connection:
        await connection.execution_options(isolation_level="AUTOCOMMIT")
        await connection.execute(text("VACUUM ANALYZE action_cases"))

    pages: list[tuple[str, object]] = []

    def remember(
        _connection: Connection, _cursor: object, statement: str, parameters: object, *_: object
    ) -> None:
        if "action_log" not in statement:
            pages.append((statement, parameters))

    event.listen(app_engine.sync_engine, "before_cursor_execute", remember)
    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=100)
        event.remove(app_engine.sync_engine, "before_cursor_execute", remember)
        plans = [
            (
                await connection.exec_driver_sql(
                    f"EXPLAIN (ANALYZE, FORMAT JSON) {statement}", parameters
                )
            ).scalar_one()[0]["Plan"]
            for statement, parameters in pages
        ]

    assert len(queue.damaged) == 2000
    assert len(pages) == 20
    for plan in plans:
        assert sum(read for _, read in _scans(plan)) <= 101


async def test_the_queue_reads_only_waiting_cases(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    waiting = [new_case(f"waiting-{number}", at=LATER) for number in range(10)]
    await store(app_engine, *waiting)
    async with owner_engine.begin() as connection:
        await connection.execute(
            text(
                """
                INSERT INTO action_cases
                SELECT 'decided-' || number, 'tickets', 'lab', 'create_ticket', 'approve_before',
                       'r', '[]', '{soc}', 2, 'rejected', now()
                FROM generate_series(1, 20000) AS number
                """
            )
        )
    async with owner_engine.connect() as connection:
        await connection.execution_options(isolation_level="AUTOCOMMIT")
        await connection.execute(text("VACUUM ANALYZE action_cases"))

    queries: list[tuple[str, object]] = []

    def remember(
        _connection: Connection, _cursor: object, statement: str, parameters: object, *_: object
    ) -> None:
        queries.append((statement, parameters))

    event.listen(app_engine.sync_engine, "before_cursor_execute", remember)
    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=20)
        event.remove(app_engine.sync_engine, "before_cursor_execute", remember)
        statement, parameters = next(item for item in queries if "changed_at >" not in item[0])
        plan = await connection.exec_driver_sql(
            f"EXPLAIN (ANALYZE, FORMAT JSON) {statement}", parameters
        )
        top = plan.scalar_one()[0]["Plan"]

    assert queue.cases == tuple(waiting)
    assert _scans(top) == [("ix_action_cases_waiting", 10)]
    # The index is in the order of the queue, so nothing has to be sorted.
    assert "'Sort'" not in str(top)


# Over the limits.
LARGE = RECEIPT.model_copy(update={"previous": {"text": "old" * MAX_PREVIOUS_BYTES}})
LONG_ID = ActionReceipt.model_validate(
    {
        "ref": {"source": "tickets", "instance": "lab", "source_id": "7" * 9000},
        "already_done": False,
    }
)
LONG_COMMENT = "Timed out. " * 1000


async def test_the_longest_case_id_can_be_stored(app_engine: AsyncEngine) -> None:
    # Letters of four bytes in no order, because an index compresses repeated text.
    case_id = "".join(
        chr(0x20000 + number * 7919 % 40000) for number in range(MAX_CASE_ID_BYTES // 4)
    )
    case = new_case(case_id)
    await store(app_engine, case)

    assert await load(app_engine, case_id) == case


@pytest.mark.parametrize("receipt", [LARGE, LONG_ID])
async def test_a_receipt_made_smaller_is_saved_once_and_recognised(
    app_engine: AsyncEngine, receipt: ActionReceipt
) -> None:
    proposed = new_case(spec=SET_SUBJECT)
    await store(app_engine, proposed)

    for _ in range(2):
        # Worked out again each time, as by a worker that did not hear the first save succeed.
        ran = proposed.done(receipt, key=KEY, at=NOW)
        async with app_engine.begin() as connection:
            await save_action_case(connection, ran)
    corrected = ran.correct(SET_SUBJECT, person="maria", at=LATER, arguments={"subject": "New"})
    async with app_engine.begin() as connection:
        await save_action_case(connection, corrected)
    found = await load(app_engine)

    assert found == corrected
    assert found is not None
    with pytest.raises(ActionStateError, match="already in the log"):
        found.done(receipt, key=KEY, at=NOW)


async def test_the_saved_receipt_shows_that_the_old_values_were_left_out(
    app_engine: AsyncEngine,
) -> None:
    await store(app_engine, new_case(spec=SET_SUBJECT).done(LARGE, key=KEY, at=NOW))

    async with app_engine.connect() as connection:
        saved = await connection.scalar(text("SELECT receipt FROM action_log WHERE step = 2"))

    assert saved["ref"] == {"source": "tickets", "instance": "lab", "source_id": "42"}
    assert saved["previous"] is None
    assert saved["previous_left_out"]["size_bytes"] > MAX_PREVIOUS_BYTES


async def test_a_saved_receipt_with_nothing_left_out_has_no_new_key(
    app_engine: AsyncEngine,
) -> None:
    await store(app_engine, new_case(spec=SET_SUBJECT).done(RECEIPT, key=KEY, at=NOW))

    async with app_engine.connect() as connection:
        saved = await connection.scalar(text("SELECT receipt FROM action_log WHERE step = 2"))

    assert set(saved) == {"ref", "already_done", "previous"}


async def test_a_shortened_failure_is_saved_once_and_recognised(app_engine: AsyncEngine) -> None:
    proposed = new_case(spec=SET_SUBJECT)
    await store(app_engine, proposed)

    for _ in range(2):
        failed = proposed.failed(key=KEY, at=NOW, comment=LONG_COMMENT)
        async with app_engine.begin() as connection:
            await save_action_case(connection, failed)
    corrected = failed.done(RECEIPT, key=KEY, at=NOW + timedelta(seconds=1)).correct(
        SET_SUBJECT, person="maria", at=LATER, arguments={"subject": "New"}
    )
    async with app_engine.begin() as connection:
        await save_action_case(connection, corrected)
    found = await load(app_engine)

    assert found == corrected
    assert found is not None
    assert len(found.log[1].comment) == MAX_COMMENT_LENGTH
    with pytest.raises(ActionStateError, match="already in the log"):
        found.failed(key=KEY, at=NOW, comment=LONG_COMMENT)


async def test_a_stored_case_over_the_limits_is_not_damaged(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    case_id = "x" * (MAX_CASE_ID_BYTES + 1)
    small = new_case(spec=SET_SUBJECT).done(RECEIPT, key=KEY, at=NOW).model_dump()
    proposed, done = small["log"]
    # Built without propose and done, as the rows from before the limits were.
    case = ActionCase.model_validate(
        small
        | {
            "case_id": case_id,
            "source": "x" * 100,
            "instance": "x" * 100,
            "reason": "x" * 10_000,
            "citations": small["citations"] * 300,
            "log": (
                proposed | {"arguments": {"subject": "x" * 1_000_000}},
                done | {"receipt": LARGE, "comment": LONG_COMMENT},
            ),
        }
    )
    await store(app_engine, case)
    async with owner_engine.begin() as connection:
        # A receipt from before this change does not have the new field.
        await connection.execute(
            text("UPDATE action_log SET receipt = (receipt::jsonb - 'previous_left_out')::json")
        )

    found = await load(app_engine, case_id)
    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=10)

    assert found == case
    assert queue.cases == (case,)
    assert queue.damaged == ()
    approved = case.approve(person="maria", at=LATER)
    async with app_engine.begin() as connection:
        await save_action_case(connection, approved)
    assert await load(app_engine, case_id) == approved


def _holding_itself() -> dict[str, object]:
    value: dict[str, object] = {"kept": 1}
    value["again"] = value
    return value


def _nested(levels: int) -> dict[str, object]:
    value: dict[str, object] = {}
    for _ in range(levels):
        value = {"a": value}
    return value


UNSTORABLE: dict[str, dict[object, object]] = {
    "broken character in a text": {"gone": "\ud800"},
    "broken character in a name": {"\ud800": 1},
    "broken character deep inside": {"rows": [{"\udfff": 1, "gone": ["\ud800"]}]},
    "not a number": {"gone": float("nan")},
    "infinite": {"gone": float("inf")},
    "bytes": {"gone": b"\x00\xff"},
    "bytes in a name": {b"gone": 1},
    "more than 32 levels": _nested(40),
    "too many digits": {"gone": 10**4300},
    "holds itself": _holding_itself(),
    "set": {"gone": {1}},
}


@pytest.mark.parametrize("values", UNSTORABLE.values(), ids=UNSTORABLE)
async def test_an_action_that_ran_is_saved_without_the_value_that_cannot_be_stored(
    app_engine: AsyncEngine, values: dict[str, object]
) -> None:
    proposed = new_case(spec=SET_SUBJECT)
    await store(app_engine, proposed)
    receipt = ActionReceipt(
        ref={"source": "tickets", "instance": "lab", "source_id": "4\x002\ud800"},
        already_done=False,
        previous={"subject": "old", "values": values},
    )

    for _ in range(2):
        # Worked out again each time, as by a worker that did not hear the first save succeed.
        ran = proposed.done(receipt, key=KEY, at=NOW, comment="Done \x00\ud800")
        async with app_engine.begin() as connection:
            await save_action_case(connection, ran)
    found = await load(app_engine)

    assert found == ran
    assert found is not None
    assert found.status is ActionStatus.WAITING_FOR_REVIEW
    saved = found.log[-1].receipt
    assert saved is not None
    assert saved.previous is not None
    assert saved.previous["subject"] == "old"
    assert saved.values_left_out is not None
    assert saved.values_left_out.places[0] == "ref.source_id"
    assert saved.values_left_out.places[1].startswith("previous.values")
    assert "characters left out" in found.log[-1].comment
    async with app_engine.begin() as connection:
        await save_action_case(connection, found.approve(person="maria", at=LATER))
    async with app_engine.connect() as connection:
        written = await connection.scalar(
            text("SELECT receipt ->> 'values_left_out' FROM action_log WHERE step = 2")
        )
    assert "ref.source_id" in written


@pytest.mark.parametrize(
    "value",
    ["\x00", {"\x00": "\x00"}, 10**4300 - 1, -(2**63) - 1, 1.7976931348623157e308, 5e-324, -0.0],
    ids=[
        "character 0",
        "character 0 in a name",
        "4300 digits",
        "over 64 bits",
        "large",
        "small",
        "-0",
    ],
)
async def test_an_unusual_old_value_that_can_be_stored_is_kept(
    app_engine: AsyncEngine, value: object
) -> None:
    receipt = RECEIPT.model_copy(update={"previous": {"value": value}})
    case = new_case(spec=SET_SUBJECT).done(receipt, key=KEY, at=NOW)
    await store(app_engine, case)

    found = await load(app_engine)

    assert found is not None
    saved = found.log[-1].receipt
    assert saved is not None
    assert saved.values_left_out is None
    assert repr(saved.previous) == repr(receipt.previous)


async def test_a_stored_receipt_with_a_broken_character_still_loads_and_goes_on(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    """Older versions stored a broken character in a text of the old values."""
    await store(app_engine, new_case(spec=SET_SUBJECT).done(RECEIPT, key=KEY, at=NOW))
    async with owner_engine.begin() as connection:
        await connection.execute(
            text("UPDATE action_log SET receipt = CAST(:value AS json) WHERE step = 2"),
            {
                "value": r'{"ref": {"source": "tickets", "instance": "lab", "source_id": "42"},'
                r' "already_done": false, "previous": {"kept": 1, "subject": "old \ud800"}}'
            },
        )

    found = await load(app_engine)
    assert found is not None
    approved = found.approve(person="maria", at=LATER)
    async with app_engine.begin() as connection:
        await save_action_case(connection, approved)

    saved = found.log[-1].receipt
    assert saved is not None
    assert saved.previous == {"kept": 1}
    # The reader is told, although the stored row has no such note.
    assert saved.values_left_out is not None
    assert saved.values_left_out.places == ("previous.subject",)
    assert await load(app_engine) == approved


async def save(engine: AsyncEngine, case: ActionCase) -> ActionCase:
    async with engine.begin() as connection:
        await save_action_case(connection, case)
    return case


def _before_the_last_try() -> ActionCase:
    """A case with failed tries and room for exactly one more."""
    case = new_case().approve(person="maria", at=NOW)
    while len(case.log) < MAX_STEPS - 4:
        sent = NOW + timedelta(microseconds=len(case.log))
        case = case.start(at=sent).failed(key=KEY, at=sent, comment="Timeout")
    return case


async def test_two_tries_at_the_same_moment_cannot_both_use_the_last_free_step(
    app_engine: AsyncEngine,
) -> None:
    await store(app_engine, _before_the_last_try())
    # Each worker loads the case by itself and sees room for its try, at the same time.
    first, second = await load(app_engine), await load(app_engine)
    assert first is not None
    assert second is not None
    first, second = first.start(at=LATER), second.start(at=LATER)

    with pytest.raises(OutdatedActionCaseError):
        await _decide_at_the_same_moment(app_engine, first, second, first_commits=True)

    stored = await load(app_engine)
    assert stored == first
    assert stored is not None
    with pytest.raises(ActionLimitError):
        stored.start(at=LATER)
    # The one that runs can save its result, and a person can still reject it meanwhile.
    rejected = await save(app_engine, stored.reject(person="maria", at=LATER))
    with pytest.raises(UnexpectedResultError) as caught:
        rejected.done(RECEIPT, key=KEY, at=LATER)
    await save(app_engine, caught.value.case)
    closed = await save(app_engine, caught.value.case.approve(person="maria", at=LATER))
    assert await load(app_engine) == closed
    assert len(closed.log) == MAX_STEPS


async def test_the_second_try_gets_the_step_when_the_first_is_undone(
    app_engine: AsyncEngine,
) -> None:
    case = _before_the_last_try()
    await store(app_engine, case)
    second = case.start(at=LATER)

    await _decide_at_the_same_moment(app_engine, case.start(at=LATER), second, first_commits=False)

    assert await load(app_engine) == second


async def test_saving_the_start_of_a_try_again_changes_nothing(app_engine: AsyncEngine) -> None:
    case = new_case(spec=SET_SUBJECT)
    await store(app_engine, case)
    started = case.start(at=LATER)

    for _ in range(2):
        await save(app_engine, started)

    assert await load(app_engine) == started


def _rejected_while_it_ran() -> ActionCase:
    started = new_case().approve(person="maria", at=NOW).start(at=NOW)
    return started.reject(person="maria", at=NOW)


def _corrected_since() -> ActionCase:
    other_ticket = SourceRef(source="tickets", instance="lab", source_id="43")
    other = RECEIPT.model_copy(update={"ref": other_ticket})
    ran = new_case(spec=SET_SUBJECT).start(at=NOW).done(other, key=KEY, at=NOW)
    return ran.correct(SET_SUBJECT, person="maria", at=NOW, arguments={"subject": "New"})


def _failed_at_the_same_time() -> ActionCase:
    return new_case(spec=SET_SUBJECT).start(at=NOW).failed(key=KEY, at=NOW, comment="Timeout")


@pytest.mark.parametrize(
    "before", [_rejected_while_it_ran, _corrected_since, _failed_at_the_same_time]
)
async def test_an_unexpected_result_is_saved_and_waits_for_a_person(
    app_engine: AsyncEngine, before: Callable[[], ActionCase]
) -> None:
    case = before()
    await store(app_engine, case)
    with pytest.raises(UnexpectedResultError) as caught:
        case.done(RECEIPT, key=KEY, at=NOW, comment="Done")

    await save(app_engine, caught.value.case)

    async with app_engine.connect() as connection:
        queue = await load_approval_queue(connection, SOC, limit=10)
    (waiting,) = queue.cases
    assert waiting == caught.value.case
    assert waiting.log[-1].receipt == RECEIPT
    with pytest.raises(ActionStateError, match="already in the log"):
        waiting.done(RECEIPT, key=KEY, at=NOW, comment="Done")


@pytest.mark.parametrize("receipt", [RECEIPT, None], ids=["done", "failed"])
async def test_a_result_is_logged_again_on_the_newest_case_until_it_is_saved(
    app_engine: AsyncEngine, receipt: ActionReceipt | None
) -> None:
    """The steps for a worker in docs/interfaces.md, while people change the case."""
    running = new_case(spec=SET_SUBJECT).start(at=NOW)
    await store(app_engine, running)

    def rejects(case: ActionCase) -> ActionCase:
        return case.reject(person="maria", at=NOW)

    def reports_another_result(case: ActionCase) -> ActionCase:
        with pytest.raises(UnexpectedResultError) as caught:
            case.failed(key="case-9:1", at=NOW, comment="Refused")
        return caught.value.case

    meanwhile = [rejects, reports_another_result]
    outdated = 0
    case: ActionCase | None = running
    while True:
        assert case is not None
        try:
            if receipt is None:
                logged = case.failed(key=KEY, at=NOW, comment="No such field")
            else:
                logged = case.done(receipt, key=KEY, at=NOW)
        except UnexpectedResultError as error:
            logged = error.case
        except ActionStateError as error:
            assert str(error) == "this result is already in the log"  # noqa: PT017
            break
        if meanwhile:
            newest = await load(app_engine)
            assert newest is not None
            await save(app_engine, meanwhile.pop(0)(newest))
        try:
            await save(app_engine, logged)
        except OutdatedActionCaseError:
            outdated += 1
        case = await load(app_engine)

    assert outdated == 2
    events = [entry.event for entry in case.log[-3:]]
    assert events == [ActionEvent.REJECTED, ActionEvent.UNEXPECTED, ActionEvent.UNEXPECTED]
    assert case.log[-1].receipt == receipt
    is_waiting = case.status is ActionStatus.WAITING_FOR_REVIEW
    assert is_waiting == (receipt is not None)


def _nested_lists(levels: int) -> object:
    return [_nested_lists(levels - 1)] if levels else []


@pytest.mark.parametrize(
    "at",
    [
        NOW - timedelta(days=1),
        datetime(1, 1, 1, tzinfo=UTC),
        datetime(9999, 12, 31, tzinfo=UTC),
        None,
    ],
    ids=["a day late", "the first year", "the last year", "no time"],
)
@pytest.mark.parametrize("source_id", ["42", "\x00"])
async def test_a_result_with_an_odd_time_or_id_and_deep_values_is_saved_whole(
    app_engine: AsyncEngine, at: datetime, source_id: str
) -> None:
    receipt = ActionReceipt.model_validate(
        {
            "ref": {"source": "tickets", "instance": "lab", "source_id": source_id},
            "already_done": False,
            "previous": {
                "deepest": _nested_lists(MAX_DEPTH - 1),
                "too deep": _nested_lists(MAX_DEPTH + 9),
            },
        }
    )
    started = new_case(spec=SET_SUBJECT).start(at=NOW)
    await store(app_engine, started)
    with pytest.raises(UnexpectedResultError) as caught:
        started.done(receipt, key=KEY, at=at, clock=lambda: LATER)

    await save(app_engine, caught.value.case)

    found = await load(app_engine)
    assert found == caught.value.case
    assert found.log[-1].receipt == receipt
    corrected = found.correct(SET_SUBJECT, person="maria", at=LATER, arguments={"subject": "New"})
    assert await save(app_engine, corrected.start(at=LATER)) == await load(app_engine)


# The texts and the JSON of every row of a case, as PostgreSQL holds them.
STORED_BYTES = text(
    """
    SELECT (SELECT sum(octet_length(case_id) + octet_length(source) + octet_length(instance)
                + octet_length(action) + octet_length(approval) + octet_length(reason)
                + octet_length(citations::text) + octet_length(array_to_string(access_labels, ''))
                + octet_length(status))
            FROM action_cases)
        + (SELECT sum(octet_length(case_id) + octet_length(event) + octet_length(status)
                + coalesce(octet_length(person), 0) + octet_length(comment)
                + coalesce(octet_length(arguments::text), 0)
                + coalesce(octet_length(receipt::text), 0))
            FROM action_log)
    """
)


async def test_the_size_is_counted_as_postgresql_stores_it_and_stays_within_the_limit(
    app_engine: AsyncEngine,
) -> None:
    large = ActionReceipt.model_validate(
        {
            "ref": {"source": "é" * 99, "instance": "😀" * 99, "source_id": "😀" * 999},
            "already_done": False,
            "previous": {"é😀\x00": "é" * (MAX_PREVIOUS_BYTES // 6 - 100), "gone": b"x"},
        }
    )
    case = new_case(spec=SET_SUBJECT, subject="é😀" * 1000)
    while case.status is ActionStatus.READY:
        with pytest.raises(UnexpectedResultError) as caught:
            case.start(at=LATER).done(
                large,
                key=f"case-9:{len(case.log)}",
                at=LATER,
                comment="😀" * MAX_COMMENT_LENGTH,
            )
        case = caught.value.case
        with suppress(ActionLimitError):
            case = case.correct(SET_SUBJECT, person="é😀", at=LATER, arguments={"subject": "é"})
    closed = case.approve(person="é😀", at=LATER, comment="é" * MAX_COMMENT_LENGTH)
    await store(app_engine, closed)

    async with app_engine.connect() as connection:
        stored = await connection.scalar(STORED_BYTES)

    # What is counted for the fixed columns is a little more than they take.
    assert stored < stored_bytes(closed) < stored + 200 * (len(closed.log) + 1)
    assert MAX_CASE_BYTES * 0.75 < stored_bytes(closed) <= MAX_CASE_BYTES


async def test_a_case_from_before_the_limits_still_loads_and_keeps_its_result(
    app_engine: AsyncEngine,
) -> None:
    stored = new_case(spec=SET_SUBJECT).model_dump()
    (proposed,) = stored["log"]
    failure = {"event": "failed", "at": NOW, "comment": "Timeout"}
    old = ActionCase.model_validate(
        stored
        | {
            "log": (
                proposed | {"arguments": {"subject": "x" * (MAX_CASE_BYTES + 1)}},
                *[failure] * (MAX_STEPS + 20),
            )
        }
    )
    await store(app_engine, old)

    found = await load(app_engine)

    assert found == old
    assert found is not None
    with pytest.raises(ActionLimitError):
        found.start(at=LATER)
    ran = await save(app_engine, found.done(RECEIPT, key=KEY, at=LATER))
    assert await load(app_engine) == ran
    approved = await save(app_engine, ran.approve(person="maria", at=LATER))
    assert await load(app_engine) == approved
