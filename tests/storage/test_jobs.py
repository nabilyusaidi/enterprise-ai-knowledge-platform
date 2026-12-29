import asyncio
import math
from collections.abc import Awaitable, Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest
from app_rights import app_rights
from pydantic import ValidationError
from sqlalchemy import Row, event, func, insert, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.storage import (
    ClaimedJob,
    ClaimLostError,
    JobStatus,
    NewJob,
    add_job,
    claim_job,
    extend_claim,
    fail_job,
    fail_used_up_jobs,
    finish_job,
    give_back_job,
    has_open_job,
    remove_ended_jobs,
    retry_job,
)
from knowledge_platform.storage.jobs import MAX_PAYLOAD_BYTES, WORKER_STOPPED, jobs

pytestmark = pytest.mark.anyio

KIND = "fetch"
MINUTE = timedelta(minutes=1)
STEP_TIMEOUT_SECONDS = 5


async def add(engine: AsyncEngine, key: str = "a", *, kind: str = KIND, attempts: int = 3) -> int:
    async with engine.begin() as connection:
        job = NewJob(kind=kind, key=key, payload={"name": key}, max_attempts=attempts)
        return (await add_job(connection, job)).job_id


async def claim(engine: AsyncEngine, *kinds: str) -> ClaimedJob | None:
    async with engine.begin() as connection:
        wanted = frozenset(kinds or {KIND})
        await fail_used_up_jobs(connection, wanted)
        return await claim_job(connection, wanted, claim_time=MINUTE)


async def make_due(engine: AsyncEngine) -> None:
    """Ends every claim and every wait, as if the time had passed."""
    async with engine.begin() as connection:
        await connection.execute(update(jobs).values(claimable_at=func.now() - MINUTE))


async def read(engine: AsyncEngine, job_id: int) -> Row:
    async with engine.connect() as connection:
        seconds = func.extract("epoch", jobs.c.claimable_at - func.now()).label("due_in")
        return (await connection.execute(select(jobs, seconds).where(jobs.c.id == job_id))).one()


async def test_a_claimed_job_holds_what_was_added(app_engine: AsyncEngine) -> None:
    payload = {"text": "naïve 🙂", "list": [1, 2.5, None, {"deep": True}]}
    async with app_engine.begin() as connection:
        added = await add_job(connection, NewJob(kind=KIND, key="a", payload=payload))

    job = await claim(app_engine)

    assert added.created
    assert added.status is JobStatus.WAITING
    assert job is not None
    assert (job.job_id, job.kind, job.key, job.attempt) == (added.job_id, KIND, "a", 1)
    assert job.model_dump()["payload"] == payload


async def test_the_same_key_twice_gives_one_job(app_engine: AsyncEngine) -> None:
    first = await add(app_engine)
    async with app_engine.begin() as connection:
        again = await add_job(connection, NewJob(kind=KIND, key="a", payload={"name": "other"}))

    assert (again.job_id, again.created) == (first, False)
    assert (await read(app_engine, first)).payload == {"name": "a"}
    assert await claim(app_engine) is not None
    assert await claim(app_engine) is None


async def test_the_same_key_is_free_for_another_kind(app_engine: AsyncEngine) -> None:
    assert await add(app_engine, kind="fetch") != await add(app_engine, kind="act")


async def test_a_finished_job_is_not_added_again(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        await finish_job(connection, job)
        again = await add_job(connection, NewJob(kind=KIND, key="a", payload={}))

    assert (again.job_id, again.created, again.status) == (job_id, False, JobStatus.FINISHED)


async def test_two_processes_adding_the_same_key_at_once_get_one_job(
    app_engine: AsyncEngine,
) -> None:
    new = NewJob(kind=KIND, key="a", payload={})
    async with app_engine.connect() as one, app_engine.connect() as two:
        first = await add_job(one, new)
        waiting = asyncio.create_task(add_job(two, new))
        await until_blocked(app_engine)
        await one.commit()
        second = await asyncio.wait_for(waiting, STEP_TIMEOUT_SECONDS)

    assert (second.job_id, second.created) == (first.job_id, False)


async def until_blocked(engine: AsyncEngine) -> None:
    """Returns once another connection to this database waits for a lock."""
    query = text(
        "SELECT count(*) FROM pg_stat_activity"
        " WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )
    async with asyncio.timeout(STEP_TIMEOUT_SECONDS), engine.connect() as connection:
        while not await connection.scalar(query):
            await connection.rollback()
            await asyncio.sleep(0.01)


async def test_two_workers_claiming_at_once_get_different_jobs(app_engine: AsyncEngine) -> None:
    ids = {await add(app_engine, key) for key in ("a", "b")}
    async with app_engine.connect() as one, app_engine.connect() as two:
        # Neither claim is committed when the other one runs.
        first = await claim_job(one, {KIND}, claim_time=MINUTE)
        async with asyncio.timeout(STEP_TIMEOUT_SECONDS):
            second = await claim_job(two, {KIND}, claim_time=MINUTE)
        await one.commit()
        await two.commit()

    assert {first.job_id, second.job_id} == ids


async def test_one_job_goes_to_one_of_two_workers(app_engine: AsyncEngine) -> None:
    await add(app_engine)
    async with app_engine.connect() as one, app_engine.connect() as two:
        assert await claim_job(one, {KIND}, claim_time=MINUTE) is not None
        async with asyncio.timeout(STEP_TIMEOUT_SECONDS):
            assert await claim_job(two, {KIND}, claim_time=MINUTE) is None


async def test_many_workers_never_share_a_job(app_engine: AsyncEngine) -> None:
    ids = [await add(app_engine, str(number)) for number in range(30)]

    async def work() -> list[int]:
        done = []
        while job := await claim(app_engine):
            done.append(job.job_id)
        return done

    async with asyncio.timeout(STEP_TIMEOUT_SECONDS * 2):
        claimed = await asyncio.gather(*(work() for _ in range(5)))

    assert sorted(job_id for done in claimed for job_id in done) == ids


async def test_a_claim_that_is_rolled_back_leaves_the_job_free(app_engine: AsyncEngine) -> None:
    await add(app_engine)
    async with app_engine.connect() as connection:
        assert await claim_job(connection, {KIND}, claim_time=MINUTE) is not None
        await connection.rollback()

    assert (await claim(app_engine)).attempt == 1


async def test_claims_the_kinds_asked_for_longest_due_first(app_engine: AsyncEngine) -> None:
    await add(app_engine, kind="act")
    later, earlier = await add(app_engine, "later"), await add(app_engine, "earlier")
    async with app_engine.begin() as connection:
        await connection.execute(
            update(jobs).where(jobs.c.id == earlier).values(claimable_at=func.now() - MINUTE)
        )

    assert (await claim(app_engine)).job_id == earlier
    assert (await claim(app_engine)).job_id == later
    assert await claim(app_engine) is None
    assert (await claim(app_engine, "act", "other")).kind == "act"


async def test_a_job_is_free_again_only_after_its_claim_ends(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine)
    await claim(app_engine)
    assert await claim(app_engine) is None
    assert 0 < (await read(app_engine, job_id)).due_in <= MINUTE.total_seconds()

    await make_due(app_engine)
    again = await claim(app_engine)

    assert (again.job_id, again.attempt) == (job_id, 2)


async def test_an_extended_claim_lasts_longer(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine)
    job = await claim(app_engine)
    await make_due(app_engine)
    async with app_engine.begin() as connection:
        await extend_claim(connection, job, claim_time=2 * MINUTE)

    assert await claim(app_engine) is None
    assert 60 < (await read(app_engine, job_id)).due_in <= 120


STEPS: dict[str, Callable[[AsyncConnection, ClaimedJob], Awaitable[object]]] = {
    "extend": lambda connection, job: extend_claim(connection, job, claim_time=MINUTE),
    "finish": finish_job,
    "retry": lambda connection, job: retry_job(connection, job, error="Timeout"),
    "fail": lambda connection, job: fail_job(connection, job, error="ConnectorError"),
}


@pytest.mark.parametrize("step", STEPS)
@pytest.mark.parametrize("ending", ["claimed again", "finished"])
async def test_a_worker_that_lost_its_claim_changes_nothing(
    app_engine: AsyncEngine, step: str, ending: str
) -> None:
    job_id = await add(app_engine)
    old = await claim(app_engine)
    await make_due(app_engine)
    new = await claim(app_engine)
    if ending == "finished":
        async with app_engine.begin() as connection:
            await finish_job(connection, new)
    before = (await read(app_engine, job_id))[:-1]

    async with app_engine.begin() as connection:
        with pytest.raises(ClaimLostError):
            await STEPS[step](connection, old)

    assert (await read(app_engine, job_id))[:-1] == before


async def test_a_finished_job_is_never_claimed(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        await finish_job(connection, job)
    await make_due(app_engine)

    assert await claim(app_engine) is None
    row = await read(app_engine, job_id)
    assert (row.status, row.claim_token, row.last_error) == ("finished", None, None)
    assert row.ended_at is not None


async def test_a_failed_job_is_tried_three_times_a_minute_apart(app_engine: AsyncEngine) -> None:
    async with app_engine.begin() as connection:
        job_id = (await add_job(connection, NewJob(kind=KIND, key="a", payload={}))).job_id
    waits = []
    for _ in range(2):
        job = await claim(app_engine)
        async with app_engine.begin() as connection:
            status = await retry_job(connection, job, error="Timeout")
        assert status is JobStatus.WAITING
        assert await claim(app_engine) is None
        waits.append(float((await read(app_engine, job_id)).due_in))
        await make_due(app_engine)

    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        assert await retry_job(connection, job, error="Timeout") is JobStatus.FAILED
    await make_due(app_engine)

    assert waits == pytest.approx([60, 60], abs=2)
    assert await claim(app_engine) is None
    row = await read(app_engine, job_id)
    assert (row.status, row.attempts, row.last_error) == ("failed", 3, "Timeout")
    assert row.ended_at is not None


@pytest.mark.parametrize(("asked", "waited"), [(0, 0), (100.5, 100.5), (1e300, 86400)])
async def test_a_wait_the_source_asked_for_is_used(
    app_engine: AsyncEngine, asked: float, waited: float
) -> None:
    job_id = await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        await retry_job(connection, job, error="Timeout", retry_after=asked)

    assert float((await read(app_engine, job_id)).due_in) == pytest.approx(waited, abs=2)


@pytest.mark.parametrize("asked", [-1, math.nan])
async def test_a_wait_that_makes_no_sense_is_refused(
    app_engine: AsyncEngine, asked: float
) -> None:
    await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        with pytest.raises(ValueError, match="retry_after"):
            await retry_job(connection, job, error="Timeout", retry_after=asked)


async def test_a_permanent_failure_stops_the_job_at_once(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        await fail_job(connection, job, error="ConnectorError")
    await make_due(app_engine)

    assert await claim(app_engine) is None
    row = await read(app_engine, job_id)
    assert (row.status, row.attempts, row.last_error) == ("failed", 1, "ConnectorError")


async def test_a_job_whose_workers_keep_stopping_fails_in_the_end(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine, attempts=2)
    for attempt in (1, 2):
        assert (await claim(app_engine)).attempt == attempt
        assert await claim(app_engine) is None
        assert (await read(app_engine, job_id)).status == "running"
        await make_due(app_engine)
    other = await add(app_engine, "other")

    assert (await claim(app_engine)).job_id == other
    row = await read(app_engine, job_id)
    assert (row.status, row.attempts, row.last_error) == ("failed", 2, WORKER_STOPPED)


async def test_used_up_jobs_are_returned_once_for_the_log(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine, attempts=1)
    await add(app_engine, "b", kind="other", attempts=1)
    await claim(app_engine)
    await claim(app_engine, "other")
    await make_due(app_engine)

    async with app_engine.begin() as connection:
        failed = await fail_used_up_jobs(connection, {KIND})
        again = await fail_used_up_jobs(connection, {KIND})
        with pytest.raises(ValueError, match="at least one kind"):
            await fail_used_up_jobs(connection, frozenset())

    assert [(job.job_id, job.kind, job.error) for job in failed] == [
        (job_id, KIND, WORKER_STOPPED)
    ]
    assert again == ()


async def test_a_used_up_job_is_never_claimed_again(app_engine: AsyncEngine) -> None:
    job_id = await add(app_engine, attempts=1)
    await claim(app_engine)
    await make_due(app_engine)

    async with app_engine.begin() as connection:
        assert await claim_job(connection, {KIND}, claim_time=MINUTE) is None
    assert (await read(app_engine, job_id)).status == "running"


async def test_an_error_message_is_refused(app_engine: AsyncEngine) -> None:
    await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        with pytest.raises(ValidationError) as caught:
            await fail_job(connection, job, error="wrong password secret-value")

    assert "secret-value" not in str(caught.value)


@pytest.mark.parametrize("value", ["secret-value\x00", "secret-value\ud800", math.nan, math.inf])
@pytest.mark.parametrize("nested", [False, True])
def test_a_payload_the_database_cannot_hold_is_refused_without_showing_it(
    value: object, nested: bool
) -> None:
    payload = {"list": [{"deep": value}]} if nested else {"name": value}
    with pytest.raises(ValidationError) as caught:
        NewJob(kind=KIND, key="a", payload=payload)

    assert "secret-value" not in str(caught.value)


async def test_a_claimed_job_does_not_show_its_payload(app_engine: AsyncEngine) -> None:
    await add(app_engine, "a")
    job = await claim(app_engine)

    assert "payload" not in repr(job)


async def test_a_claim_needs_a_kind_and_a_sensible_time(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(ValueError, match="kinds"):
            await claim_job(connection, frozenset(), claim_time=MINUTE)
        with pytest.raises(ValidationError):
            await claim_job(connection, {KIND}, claim_time=timedelta(0))


async def test_the_app_account_has_only_these_rights(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        assert await app_rights(connection, "jobs") == {
            "SELECT",
            "DELETE",
            "INSERT (kind)",
            "INSERT (key)",
            "INSERT (payload)",
            "INSERT (max_attempts)",
            "UPDATE (status)",
            "UPDATE (attempts)",
            "UPDATE (claimable_at)",
            "UPDATE (claim_token)",
            "UPDATE (last_error)",
            "UPDATE (ended_at)",
        }


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"kind": ""}, "ck_jobs_kind"),
        ({"kind": "k" * 64}, "ck_jobs_kind"),
        ({"key": ""}, "ck_jobs_key"),
        ({"key": "k" * 301}, "ck_jobs_key"),
        ({"payload": {"a": "x" * 8192}}, "ck_jobs_payload"),
        ({"max_attempts": 0}, "ck_jobs_max_attempts"),
        ({"max_attempts": 21}, "ck_jobs_max_attempts"),
        ({"last_error": "a message"}, "ck_jobs_last_error"),
        ({"last_error": "E" * 101}, "ck_jobs_last_error"),
    ],
)
async def test_the_table_keeps_the_limits_too(
    owner_engine: AsyncEngine, values: dict[str, object], constraint: str
) -> None:
    row = {"kind": KIND, "key": "a", "payload": {}, "max_attempts": 3} | values
    async with owner_engine.connect() as connection:
        with pytest.raises(IntegrityError) as caught:
            await connection.execute(insert(jobs).values(**row))

    assert caught.value.orig.diag.constraint_name == constraint


# Each value is as large as the limit allows, counted the way PostgreSQL writes it.
@pytest.mark.parametrize(
    "payload",
    [
        {"a": "x" * (MAX_PAYLOAD_BYTES - len('{"a": ""}'))},
        {"a": "é" * ((MAX_PAYLOAD_BYTES - len('{"a": ""}')) // 2)},
        {"a": [1e300] * 25, "b": -1.5e-300},
        {"a": [1.5] * ((MAX_PAYLOAD_BYTES - len('{"a": []}') + 2) // len("1.5, "))},
        {"a": ['\n\x01"' * 600]},
    ],
)
async def test_a_payload_that_passes_our_check_fits_in_the_table(
    app_engine: AsyncEngine, payload: dict[str, object]
) -> None:
    async with app_engine.begin() as connection:
        await add_job(connection, NewJob(kind=KIND, key="a", payload=payload))

    assert await claim(app_engine) is not None


@pytest.mark.parametrize(
    "payload",
    [
        {"a": "x" * (MAX_PAYLOAD_BYTES - len('{"a": ""}') + 1)},
        {"a": "é" * (MAX_PAYLOAD_BYTES // 2)},
        # Short in Python, but PostgreSQL writes every zero.
        {"a": [1e300] * 28},
    ],
)
def test_a_payload_over_the_limit_is_refused(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="at most 8192 bytes"):
        NewJob(kind=KIND, key="a", payload=payload)


async def test_claiming_does_not_wait_for_a_used_up_job_that_is_locked(
    app_engine: AsyncEngine,
) -> None:
    used_up = await add(app_engine, "used up", attempts=1)
    await claim(app_engine)
    await make_due(app_engine)
    free = await add(app_engine, "free")
    async with app_engine.connect() as other:
        await other.execute(select(jobs.c.id).where(jobs.c.id == used_up).with_for_update())
        async with asyncio.timeout(STEP_TIMEOUT_SECONDS):
            assert (await claim(app_engine)).job_id == free


async def test_a_long_transaction_sees_jobs_that_became_due_since_it_began(
    app_engine: AsyncEngine,
) -> None:
    async with app_engine.connect() as connection:
        await connection.execute(text("SELECT 1"))
        job_id = await add(app_engine)

        assert (await claim_job(connection, {KIND}, claim_time=MINUTE)).job_id == job_id


async def test_claiming_reads_one_job_however_long_the_backlog_is(
    owner_engine: AsyncEngine,
) -> None:
    async with owner_engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO jobs (kind, key, payload, max_attempts, claimable_at)"
                " SELECT 'fetch', n::text, '{}', 3, now() - interval '1 minute'"
                " FROM generate_series(1, 5000) n"
            )
        )
        await connection.execute(text("ANALYZE jobs"))
    statements = []

    @event.listens_for(owner_engine.sync_engine, "before_cursor_execute")
    def remember(
        _connection: object, _cursor: object, sql: str, values: object, *_: object
    ) -> None:
        statements.append((sql, values))

    async with owner_engine.connect() as connection:
        await fail_used_up_jobs(connection, {KIND})
        await claim_job(connection, {KIND}, claim_time=MINUTE)
    event.remove(owner_engine.sync_engine, "before_cursor_execute", remember)

    plans = []
    for sql, values in statements:
        async with owner_engine.connect() as connection:
            rows = await connection.exec_driver_sql(
                f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}", values
            )
            plans.append(rows.scalar_one()[0]["Plan"])

    clean_up, take = (list(scans(plan)) for plan in plans)
    assert "ix_jobs_used_up" in {scan.get("Index Name") for scan in clean_up}
    assert "ix_jobs_claimable_at_id" in {scan.get("Index Name") for scan in take}
    assert sum(rows_read(scan) for scan in clean_up) == 0
    assert sum(rows_read(scan) for scan in take) <= 2


def scans(plan: dict) -> Iterator[dict]:
    """Every step of the plan that reads the table or an index."""
    if "Scan" in plan["Node Type"]:
        yield plan
    for step in plan.get("Plans", []):
        yield from scans(step)


def rows_read(scan: dict) -> float:
    return scan["Actual Loops"] * (scan["Actual Rows"] + scan.get("Rows Removed by Filter", 0))


async def has_open(engine: AsyncEngine, payload: dict[str, object], *kinds: str) -> bool:
    async with engine.connect() as connection:
        return await has_open_job(connection, frozenset(kinds or {KIND}), payload)


async def test_a_job_is_open_until_it_ends(app_engine: AsyncEngine) -> None:
    await add(app_engine)
    waiting = await has_open(app_engine, {"name": "a"})
    job = await claim(app_engine)
    running = await has_open(app_engine, {"name": "a"})
    async with app_engine.begin() as connection:
        await finish_job(connection, job)

    assert (waiting, running) == (True, True)
    assert not await has_open(app_engine, {"name": "a"})


async def test_an_open_job_of_another_kind_or_payload_does_not_count(
    app_engine: AsyncEngine,
) -> None:
    await add(app_engine)

    assert not await has_open(app_engine, {"name": "b"})
    assert not await has_open(app_engine, {"name": "a"}, "other")
    assert await has_open(app_engine, {}, "other", KIND)


async def test_asking_for_an_open_job_needs_a_kind(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(ValueError, match="at least one kind"):
            await has_open_job(connection, frozenset(), {})


async def test_looking_for_an_open_job_skips_the_ended_ones(owner_engine: AsyncEngine) -> None:
    async with owner_engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO jobs (kind, key, payload, max_attempts, status, ended_at)"
                " SELECT 'fetch', n::text, '{\"name\": \"a\"}', 3, 'finished', now()"
                " FROM generate_series(1, 5000) n"
            )
        )
        await connection.execute(text("ANALYZE jobs"))
    plans = []

    @event.listens_for(owner_engine.sync_engine, "before_cursor_execute")
    def explain(_connection: object, cursor: Any, sql: str, values: object, *_: object) -> None:  # noqa: ANN401
        cursor.execute(f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}", values)
        plans.append(cursor.fetchone()[0][0]["Plan"])

    try:
        assert not await has_open(owner_engine, {"name": "a"})
    finally:
        event.remove(owner_engine.sync_engine, "before_cursor_execute", explain)

    found = [scan for plan in plans for scan in scans(plan)]
    assert {scan.get("Index Name") for scan in found} == {"ix_jobs_claimable_at_id"}
    assert sum(rows_read(scan) for scan in found) == 0


DAY = timedelta(days=1)


async def add_old_jobs(
    engine: AsyncEngine, status: str, *, count: int = 1, days: int = 10
) -> None:
    """Jobs that were made and ended this long ago. Needs the owner account."""
    ended = status in ("finished", "failed")
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO jobs (kind, key, payload, max_attempts, status, claim_token,"
                " claimable_at, created_at, ended_at)"
                " SELECT 'fetch', :status || :days || '-' || n, '{}', 3, :status,"
                " CASE WHEN :status = 'running' THEN gen_random_uuid() END, old, old,"
                " CASE WHEN :ended THEN old END"
                " FROM generate_series(1, :count) n,"
                " (SELECT now() - :days * interval '1 day') t(old)"
            ),
            {"status": status, "days": days, "ended": ended, "count": count},
        )


async def remove(
    engine: AsyncEngine, status: JobStatus, *kinds: str, age: timedelta = DAY, limit: int = 100
) -> int:
    async with engine.begin() as connection:
        return await remove_ended_jobs(
            connection, frozenset(kinds or {KIND}), status=status, older_than=age, limit=limit
        )


async def statuses(engine: AsyncEngine) -> list[str]:
    async with engine.connect() as connection:
        return list(await connection.scalars(select(jobs.c.status).order_by(jobs.c.id)))


@pytest.mark.parametrize("status", [JobStatus.FINISHED, JobStatus.FAILED])
async def test_only_ended_jobs_of_the_asked_status_are_removed(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, status: JobStatus
) -> None:
    every_status = [str(each) for each in JobStatus]
    for each in every_status:
        await add_old_jobs(owner_engine, each)

    assert await remove(app_engine, status) == 1
    assert await statuses(app_engine) == [each for each in every_status if each != status]


@pytest.mark.parametrize("status", [JobStatus.WAITING, JobStatus.RUNNING])
async def test_an_open_job_can_never_be_removed(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, status: JobStatus
) -> None:
    await add_old_jobs(owner_engine, status)

    with pytest.raises(ValueError, match="ended"):
        await remove(app_engine, status)
    assert await statuses(app_engine) == [status]


async def test_the_age_counts_from_the_end_of_the_job(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    await add_old_jobs(owner_engine, "finished", days=10)
    await add_old_jobs(owner_engine, "waiting", days=30)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        await finish_job(connection, job)

    assert await remove(app_engine, JobStatus.FINISHED, age=11 * DAY) == 0
    assert await remove(app_engine, JobStatus.FINISHED, age=9 * DAY) == 1
    assert (await read(app_engine, job.job_id)).status == "finished"


async def test_jobs_are_removed_in_batches_with_the_oldest_first(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    await add_old_jobs(owner_engine, "finished", days=10, count=2)
    await add_old_jobs(owner_engine, "finished", days=20, count=3)

    assert await remove(app_engine, JobStatus.FINISHED, limit=3) == 3
    async with app_engine.connect() as connection:
        keys = set(await connection.scalars(select(jobs.c.key)))
    assert keys == {"finished10-1", "finished10-2"}
    assert await remove(app_engine, JobStatus.FINISHED, limit=3) == 2


async def test_jobs_of_another_kind_are_kept(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    await add_old_jobs(owner_engine, "finished")

    assert await remove(app_engine, JobStatus.FINISHED, "act") == 0
    with pytest.raises(ValueError, match="at least one kind"):
        async with app_engine.begin() as connection:
            await remove_ended_jobs(
                connection, frozenset(), status=JobStatus.FINISHED, older_than=DAY, limit=1
            )


@pytest.mark.parametrize(("age", "limit"), [(-DAY, 1), (timedelta(0), 1), (DAY, 0)])
async def test_removing_needs_an_age_and_a_limit(
    app_engine: AsyncEngine, age: timedelta, limit: int
) -> None:
    with pytest.raises(ValueError, match="more than zero"):
        await remove(app_engine, JobStatus.FINISHED, age=age, limit=limit)


async def test_the_key_of_a_removed_job_can_be_used_again(app_engine: AsyncEngine) -> None:
    first = await add(app_engine)
    job = await claim(app_engine)
    async with app_engine.begin() as connection:
        await finish_job(connection, job)

    assert await remove(app_engine, JobStatus.FINISHED, age=timedelta(microseconds=1)) == 1
    assert await add(app_engine) != first
    assert await claim(app_engine) is not None


class RemovedAfterInsert:
    """A connection during which the clean-up removes every job, right after an insert."""

    def __init__(self, connection: AsyncConnection, engine: AsyncEngine, *, times: int) -> None:
        self._connection = connection
        self._engine = engine
        self._times = times

    async def execute(self, statement: Any) -> Any:  # noqa: ANN401
        result = await self._connection.execute(statement)
        if statement.is_insert and self._times:
            self._times -= 1
            async with self._engine.begin() as other:
                await other.execute(text("DELETE FROM jobs"))
        return result


async def test_a_job_removed_while_it_is_added_again_is_added_as_new(
    app_engine: AsyncEngine,
) -> None:
    first = await add(app_engine)
    new = NewJob(kind=KIND, key="a", payload={})
    async with app_engine.begin() as connection:
        added = await add_job(RemovedAfterInsert(connection, app_engine, times=1), new)

    assert added.created
    assert added.job_id != first
    assert await statuses(app_engine) == ["waiting"]


async def test_removing_does_not_wait_for_a_locked_job(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    await add_old_jobs(owner_engine, "finished", count=2)
    async with app_engine.connect() as other:
        await other.execute(select(jobs.c.id).order_by(jobs.c.id).limit(1).with_for_update())
        async with asyncio.timeout(STEP_TIMEOUT_SECONDS):
            assert await remove(app_engine, JobStatus.FINISHED) == 1


async def test_removing_reads_only_the_jobs_that_are_old_enough(owner_engine: AsyncEngine) -> None:
    await add_old_jobs(owner_engine, "finished", days=2, count=5000)
    await add_old_jobs(owner_engine, "finished", days=10, count=5)
    async with owner_engine.begin() as connection:
        await connection.execute(text("ANALYZE jobs"))
    plans = []

    @event.listens_for(owner_engine.sync_engine, "before_cursor_execute")
    def explain(_connection: object, cursor: Any, sql: str, values: object, *_: object) -> None:  # noqa: ANN401
        cursor.execute(f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}", values)
        plans.append(cursor.fetchone()[0][0]["Plan"])

    try:
        await remove(owner_engine, JobStatus.FINISHED, age=9 * DAY)
    finally:
        event.remove(owner_engine.sync_engine, "before_cursor_execute", explain)

    found = [scan for plan in plans for scan in scans(plan)]
    assert "ix_jobs_status_ended_at" in {scan.get("Index Name") for scan in found}
    assert sum(rows_read(scan) for scan in found) <= 15


async def test_a_job_that_is_given_back_keeps_all_its_tries(app_engine: AsyncEngine) -> None:
    async with app_engine.begin() as connection:
        await add_job(connection, NewJob(kind="sync", key="k", payload={}, max_attempts=1))
    for _ in range(3):
        async with app_engine.begin() as connection:
            job = await claim_job(connection, {"sync"}, claim_time=timedelta(minutes=1))
        assert job.attempt == 1
        async with app_engine.begin() as connection:
            await give_back_job(connection, job, reason="WorkerStopping")
    async with app_engine.begin() as connection:
        with pytest.raises(ClaimLostError):
            await give_back_job(connection, job, reason="WorkerStopping")
