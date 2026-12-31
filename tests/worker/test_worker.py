import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest
from fake_embedder import FakeEmbedder
from sqlalchemy import func, insert, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.core import (
    ConnectorError,
    Document,
    FetchPage,
    PackSource,
    RawItem,
    Record,
    SourceRef,
    TemporaryConnectorError,
)
from knowledge_platform.embedding import (
    EmbeddingClient,
    EmbeddingError,
    EmbeddingSettings,
    TemporaryEmbeddingError,
)
from knowledge_platform.storage import (
    DatabaseCheckpointStore,
    DatabaseSettings,
    claim_job,
    count_missing_embeddings,
    create_database_engine,
    remove_ended_jobs,
)
from knowledge_platform.storage.connector_positions import connector_positions
from knowledge_platform.storage.documents import chunks, documents
from knowledge_platform.storage.jobs import jobs
from knowledge_platform.storage.records import records
from knowledge_platform.worker import embedding_report
from knowledge_platform.worker.__main__ import run
from knowledge_platform.worker.jobs import (
    ALL_KINDS,
    REMOVABLE_KINDS,
    JobKind,
    ReadPayload,
    add_read_job,
)
from knowledge_platform.worker.settings import WorkerSettings
from knowledge_platform.worker.sources import ReadableSource
from knowledge_platform.worker.worker import Worker

pytestmark = pytest.mark.anyio
PAGE_SIZE = 2
RUN_LIMIT_SECONDS = 20


def _map(raw: RawItem) -> Record:
    if raw.payload.get("broken"):
        raise ValueError("s3cret")
    return Record(
        ref=raw.ref,
        kind="ticket",
        title=str(raw.payload["title"]),
        access_label="staff",
        occurred_at=None,
    )


@dataclass
class Source:
    """A source whose items never change place. The cursor is how many were read."""

    source: str = "tickets"
    instance: str = "lab"
    titles: list[str] = field(default_factory=lambda: ["a", "b", "c"])
    broken: frozenset[str] = frozenset()
    # A title without a label here gets "staff".
    labels: dict[str, str] = field(default_factory=dict)
    problem: Exception | None = None
    calls: int = 0
    on_fetch: Callable[[], None] = lambda: None

    async def fetch(self, cursor: str | None) -> FetchPage:
        self.calls += 1
        self.on_fetch()
        if self.problem is not None:
            raise self.problem
        start = int(cursor or 0)
        titles = self.titles[start : start + PAGE_SIZE]
        end = start + len(titles)
        return FetchPage(
            items=tuple(
                RawItem(
                    ref=SourceRef(source=self.source, instance=self.instance, source_id=title),
                    payload={
                        "title": title,
                        "broken": title in self.broken,
                        "label": self.labels.get(title, "staff"),
                    },
                )
                for title in titles
            ),
            deleted=(),
            cursor=str(end),
            has_more=end < len(self.titles),
        )


@dataclass
class Clock:
    now: float = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def _map_document(raw: RawItem) -> Document:
    return Document(
        ref=raw.ref,
        kind="runbook",
        title=str(raw.payload["title"]),
        access_label=str(raw.payload["label"]),
        updated_at=datetime(2026, 12, 27, tzinfo=UTC),
        text=f"# {raw.payload['title']}\n\nCheck the logs.",
    )


TICKETS = PackSource(source="tickets", item_type=Record, mapping=_map)
RUNBOOKS = PackSource(source="runbooks", item_type=Document, mapping=_map_document)


def _worker(
    engine: AsyncEngine,
    *sources: Source,
    clock: Clock,
    interval: int = 60,
    embedder: FakeEmbedder | None = None,
) -> Worker:
    return Worker(
        engine,
        [
            ReadableSource(
                connector=source,
                source=RUNBOOKS
                if source.source == RUNBOOKS.source
                else TICKETS.model_copy(update={"source": source.source}),
                interval_seconds=interval,
            )
            for source in sources
        ],
        embedder or FakeEmbedder(),
        clock=clock,
        poll_seconds=0.01,
    )


async def _run_all(worker: Worker) -> None:
    await worker.add_due_jobs()
    while await worker.run_next_job():
        pass


async def _titles(engine: AsyncEngine) -> list[str]:
    async with engine.connect() as connection:
        return list(await connection.scalars(select(records.c.title).order_by(records.c.title)))


async def _job_states(engine: AsyncEngine) -> list[tuple[str, int, str | None]]:
    async with engine.connect() as connection:
        rows = await connection.execute(
            select(jobs.c.status, jobs.c.attempts, jobs.c.last_error).order_by(jobs.c.id)
        )
        return [tuple(row) for row in rows]


async def _wait_of_last_job(engine: AsyncEngine) -> float:
    waiting = func.extract("epoch", jobs.c.claimable_at - func.now())
    async with engine.connect() as connection:
        return float(await connection.scalar(select(waiting).order_by(jobs.c.id.desc()).limit(1)))


async def _make_jobs_due(engine: AsyncEngine) -> None:
    async with engine.begin() as connection:
        await connection.execute(update(jobs).values(claimable_at=func.now()))


async def _ask_for_reread(engine: AsyncEngine, source: Source, *, remove_missing: bool) -> bool:
    payload = ReadPayload(
        source=source.source, instance=source.instance, remove_missing=remove_missing
    )
    async with engine.begin() as connection:
        return await add_read_job(connection, JobKind.REREAD, payload, moment=1)


async def test_stores_every_page_and_the_position(app_engine: AsyncEngine) -> None:
    await _run_all(_worker(app_engine, Source(), clock=Clock()))

    assert await _titles(app_engine) == ["a", "b", "c"]
    async with app_engine.connect() as connection:
        assert await connection.scalar(select(connector_positions.c.cursor)) == "3"
    assert await _job_states(app_engine) == [("finished", 1, None)]


async def test_each_source_is_checked_at_its_own_interval(app_engine: AsyncEngine) -> None:
    clock = Clock()
    source = Source()
    worker = _worker(app_engine, source, clock=clock, interval=60)
    await _run_all(worker)
    calls = source.calls

    clock.now += 30
    await _run_all(worker)
    assert source.calls == calls

    clock.now += 30
    source.titles.append("d")
    await _run_all(worker)
    assert await _titles(app_engine) == ["a", "b", "c", "d"]


async def test_reading_goes_on_by_itself_after_an_hour_without_the_source(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock()
    source = Source()
    worker = _worker(app_engine, source, clock=clock)
    await _run_all(worker)
    source.problem = TemporaryConnectorError("no answer")
    source.titles += ["d", "e", "f"]

    with caplog.at_level(logging.INFO):
        for _ in range(60):
            clock.now += 60
            await _run_all(worker)
            await _make_jobs_due(app_engine)
        source.problem = None
        clock.now += 60
        await _run_all(worker)

    assert await _titles(app_engine) == ["a", "b", "c", "d", "e", "f"]
    assert sum("tickets lab: failed" in message for message in caplog.messages) == 1
    ended = [state[0] for state in await _job_states(app_engine)].count("failed")
    assert ended == 20
    (error,) = _errors(caplog)
    assert "Later ones with this error are only counted" in error
    (recovery,) = [message for message in caplog.messages if "reading again" in message]
    assert "read jobs that failed for good: 20" in recovery


async def test_a_wait_the_source_asks_for_is_kept(app_engine: AsyncEngine) -> None:
    clock = Clock()
    source = Source(problem=TemporaryConnectorError("busy", retry_after=600))
    worker = _worker(app_engine, source, clock=clock)
    await _run_all(worker)

    assert 590 < await _wait_of_last_job(app_engine) <= 600

    # The last try fails too. The next scheduled job must keep the wait as well.
    for _ in range(2):
        await _make_jobs_due(app_engine)
        await _run_all(worker)
    assert await _job_states(app_engine) == [("failed", 3, "TemporaryConnectorError")]
    clock.now += 540
    await _run_all(worker)
    assert source.calls == 3
    clock.now += 60
    await _run_all(worker)
    assert source.calls == 4


async def test_a_source_that_asks_for_no_wait_still_gets_one(app_engine: AsyncEngine) -> None:
    source = Source(problem=TemporaryConnectorError("busy", retry_after=0))
    await _run_all(_worker(app_engine, source, clock=Clock()))

    assert source.calls == 1
    assert 4 < await _wait_of_last_job(app_engine) <= 5


async def test_a_connector_error_stops_only_that_source_until_a_restart(
    app_engine: AsyncEngine,
) -> None:
    clock = Clock()
    refused = Source(source="mail", titles=["m"], problem=ConnectorError("login refused"))
    healthy = Source()
    worker = _worker(app_engine, refused, healthy, clock=clock)
    await _run_all(worker)
    clock.now += 60
    healthy.titles.append("d")
    await _run_all(worker)

    assert refused.calls == 1
    assert await _titles(app_engine) == ["a", "b", "c", "d"]

    refused.problem = None
    # A restart in the same minute tries again at once.
    clock.now += 1
    await _run_all(_worker(app_engine, refused, clock=clock))
    assert "m" in await _titles(app_engine)


async def test_a_fault_in_a_connector_is_tried_again_without_its_message(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    source = Source(problem=RuntimeError("s3cret"))
    await _run_all(_worker(app_engine, source, clock=Clock()))

    assert await _job_states(app_engine) == [("waiting", 1, "UnexpectedError")]
    assert "RuntimeError at test_worker.py" in caplog.text
    assert "s3cret" not in caplog.text


async def test_an_item_that_cannot_be_mapped_does_not_hold_up_the_page(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    source = Source(broken=frozenset({"b"}))
    await _run_all(_worker(app_engine, source, clock=Clock()))

    assert await _titles(app_engine) == ["a", "c"]
    assert "'tickets' 'lab' 'b'" in caplog.text
    assert "s3cret" not in caplog.text


async def test_a_reread_starts_over_and_can_remove_what_is_gone(app_engine: AsyncEngine) -> None:
    source = Source()
    worker = _worker(app_engine, source, clock=Clock())
    await _run_all(worker)
    source.titles = ["a", "x"]

    assert await _ask_for_reread(app_engine, source, remove_missing=True)
    assert not await _ask_for_reread(app_engine, source, remove_missing=True)
    await _run_all(worker)

    assert await _titles(app_engine) == ["a", "x"]


async def test_a_reread_keeps_missing_items_unless_asked(app_engine: AsyncEngine) -> None:
    source = Source()
    worker = _worker(app_engine, source, clock=Clock())
    await _run_all(worker)
    source.titles = ["a", "x"]

    await _ask_for_reread(app_engine, source, remove_missing=False)
    await _run_all(worker)

    assert await _titles(app_engine) == ["a", "b", "c", "x"]


async def test_no_scheduled_job_is_added_next_to_an_open_one(app_engine: AsyncEngine) -> None:
    clock = Clock()
    worker = _worker(app_engine, Source(), clock=clock)
    for _ in range(3):
        await worker.add_due_jobs()
        clock.now += 60

    assert len(await _job_states(app_engine)) == 1


async def test_a_job_for_a_source_that_is_not_enabled_fails(app_engine: AsyncEngine) -> None:
    await _ask_for_reread(app_engine, Source(source="gone"), remove_missing=False)
    await _run_all(_worker(app_engine, Source(), clock=Clock()))

    assert ("failed", 1, "UnknownSource") in await _job_states(app_engine)


async def test_stops_after_the_page_and_carries_on_after_a_restart(
    app_engine: AsyncEngine,
) -> None:
    source = Source()
    worker = _worker(app_engine, source, clock=Clock())
    source.on_fetch = worker.stop
    async with asyncio.timeout(RUN_LIMIT_SECONDS):
        await worker.run()
    # Stopped before the first job was claimed, or after its first page. Never in between.
    assert await _titles(app_engine) in ([], ["a", "b"])

    source.on_fetch = lambda: None
    later = Clock(now=Clock().now + 60)
    await _run_all(_worker(app_engine, source, clock=later))
    assert await _titles(app_engine) == ["a", "b", "c"]


async def test_the_loop_survives_a_database_error_and_hides_its_details(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("knowledge_platform.worker.worker.WAIT_AFTER_FAILURE_SECONDS", 0.01)
    source = Source()
    worker = _worker(app_engine, source, clock=Clock())
    add, failures = worker.add_due_jobs, 0

    async def fail_first() -> bool:
        nonlocal failures
        failures += 1
        if failures < 3:
            async with app_engine.connect() as connection:
                await connection.execute(text("SELECT 's3cret'::int"))
        return await add()

    monkeypatch.setattr(worker, "add_due_jobs", fail_first)
    with caplog.at_level(logging.INFO):
        async with asyncio.timeout(RUN_LIMIT_SECONDS):
            running = asyncio.create_task(worker.run())
            while await _titles(app_engine) != ["a", "b", "c"]:  # noqa: ASYNC110
                await asyncio.sleep(0.02)
            worker.stop()
            await running

    assert sum("Failed at adding jobs" in message for message in caplog.messages) == 1
    assert "SQLSTATE 22P02" in caplog.text
    assert "s3cret" not in caplog.text
    assert OperationalError.__name__ not in caplog.text


async def test_a_stopped_source_is_not_called_for_a_job_of_another_worker(
    app_engine: AsyncEngine,
) -> None:
    clock = Clock()
    source = Source(problem=ConnectorError("login refused"))
    worker = _worker(app_engine, source, clock=clock)
    await _run_all(worker)
    clock.now += 60
    await _worker(app_engine, source, clock=clock).add_due_jobs()
    await worker.run_next_job()

    assert source.calls == 1
    assert (await _job_states(app_engine))[-1] == ("failed", 1, "SourceStopped")


async def test_a_message_of_a_connector_cannot_fake_a_log_line(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    source = Source(problem=ConnectorError("bad name\nERROR all is lost"))
    await _run_all(_worker(app_engine, source, clock=Clock()))

    assert "bad name" in caplog.text
    assert not any("\n" in message for message in caplog.messages)


async def test_a_reread_that_fails_for_good_says_so(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    source = Source()
    await _ask_for_reread(app_engine, source, remove_missing=False)
    async with app_engine.begin() as connection:
        await connection.execute(update(jobs).values(attempts=jobs.c.max_attempts - 1))
    worker = _worker(app_engine, source, clock=Clock())
    source.problem = TemporaryConnectorError("busy")
    await worker.run_next_job()

    assert "The reread failed, ask for it again" in caplog.text


async def _age_jobs(engine: AsyncEngine, *, days: int) -> None:
    age = timedelta(days=days)
    async with engine.begin() as connection:
        await connection.execute(
            update(jobs).values(
                claimable_at=jobs.c.claimable_at - age, ended_at=jobs.c.ended_at - age
            )
        )


async def _add_ended_job(
    engine: AsyncEngine, status: str, *, days: int, kind: str = JobKind.READ
) -> None:
    """A job that ended this long ago. Needs the owner account."""
    async with engine.begin() as connection:
        await connection.execute(
            insert(jobs).values(
                kind=kind,
                key=f"{status} {days}",
                payload={},
                max_attempts=1,
                status=status,
                ended_at=func.now() - timedelta(days=days),
            )
        )


async def _keys(engine: AsyncEngine) -> set[str]:
    async with engine.connect() as connection:
        return set(await connection.scalars(select(jobs.c.key)))


async def _remove_all(worker: Worker) -> None:
    while await worker.remove_old_jobs():
        pass


async def test_old_jobs_are_removed_and_failed_ones_are_kept_longer(
    app_engine: AsyncEngine,
) -> None:
    clock = Clock()
    worker = _worker(app_engine, Source(), clock=clock)
    await _ask_for_reread(app_engine, Source(source="gone"), remove_missing=False)
    await _run_all(worker)
    assert sorted(state[0] for state in await _job_states(app_engine)) == ["failed", "finished"]

    await _age_jobs(app_engine, days=8)
    await _remove_all(worker)
    assert [state[0] for state in await _job_states(app_engine)] == ["failed"]

    await _age_jobs(app_engine, days=23)
    clock.now += 3600
    await _remove_all(worker)
    assert await _job_states(app_engine) == []


async def test_open_jobs_are_never_removed_however_old(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    worker = _worker(app_engine, Source(), Source(source="mail"), clock=Clock())
    await worker.add_due_jobs()
    async with app_engine.begin() as connection:
        await claim_job(connection, ALL_KINDS, claim_time=timedelta(minutes=1))
    # The control: it shows that jobs of this age are removed.
    await _add_ended_job(owner_engine, "finished", days=0)
    await _age_jobs(app_engine, days=3000)
    await _remove_all(worker)

    assert sorted(state[0] for state in await _job_states(app_engine)) == ["running", "waiting"]


async def test_more_than_one_batch_is_removed_and_then_not_before_an_hour(
    app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("knowledge_platform.worker.worker.REMOVE_BATCH", 1)
    clock = Clock()
    worker = _worker(app_engine, Source(), Source(source="mail"), clock=clock)
    await _run_all(worker)
    await _age_jobs(app_engine, days=8)

    assert await worker.remove_old_jobs()
    assert len(await _job_states(app_engine)) == 1
    await _remove_all(worker)
    assert await _job_states(app_engine) == []

    clock.now += 60
    await _run_all(worker)
    await _age_jobs(app_engine, days=8)
    await _remove_all(worker)
    assert len(await _job_states(app_engine)) == 2
    clock.now += 3600
    await _remove_all(worker)
    assert await _job_states(app_engine) == []


async def test_reading_goes_on_after_its_old_jobs_are_removed(app_engine: AsyncEngine) -> None:
    clock = Clock()
    source = Source()
    worker = _worker(app_engine, source, clock=clock)
    await _run_all(worker)
    await _age_jobs(app_engine, days=8)
    await _remove_all(worker)
    assert await _job_states(app_engine) == []
    calls = source.calls

    # Not due yet, so the missing job must not start a read.
    await _run_all(worker)
    assert source.calls == calls
    clock.now += 60
    source.titles.append("d")
    await _run_all(worker)
    assert await _titles(app_engine) == ["a", "b", "c", "d"]


async def test_a_clean_up_that_fails_does_not_stop_the_reading(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("knowledge_platform.worker.worker.WAIT_AFTER_FAILURE_SECONDS", 0.01)
    failures, works = 0, False

    async def fail(*arguments: object, **options: object) -> int:
        nonlocal failures
        if works:
            return 0
        failures += 1
        raise RuntimeError("s3cret")

    monkeypatch.setattr("knowledge_platform.worker.worker.remove_ended_jobs", fail)
    worker = _worker(app_engine, Source(), clock=Clock())
    with caplog.at_level(logging.INFO):
        async with asyncio.timeout(RUN_LIMIT_SECONDS):
            running = asyncio.create_task(worker.run())
            while (  # noqa: ASYNC110
                failures < 3 or await _titles(app_engine) != ["a", "b", "c"]
            ):
                await asyncio.sleep(0.02)
            works = True
            while "Working again: removing old jobs" not in caplog.messages:  # noqa: ASYNC110
                await asyncio.sleep(0.02)
            worker.stop()
            await running

    assert sum("Failed at removing old jobs" in message for message in caplog.messages) == 1
    assert "s3cret" not in caplog.text


# Neither number is a default. Each job would be treated otherwise with the defaults, or with the
# two numbers swapped.
KEEP = {"keep_finished_days": 3, "keep_failed_days": 12}


async def _add_jobs_around_the_limits(engine: AsyncEngine) -> None:
    for status, days in (("finished", 2), ("finished", 4), ("failed", 4), ("failed", 13)):
        await _add_ended_job(engine, status, days=days)


async def test_the_worker_keeps_jobs_as_long_as_it_is_told(
    owner_engine: AsyncEngine, app_engine: AsyncEngine
) -> None:
    await _add_jobs_around_the_limits(owner_engine)
    await _remove_all(Worker(app_engine, [], FakeEmbedder(), **KEEP))

    assert await _keys(app_engine) == {"finished 2", "failed 4"}


async def test_the_settings_of_how_long_to_keep_jobs_reach_the_worker(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _add_jobs_around_the_limits(owner_engine)
    monkeypatch.setattr(Worker, "run", _remove_all)
    await run(app_settings, EmbeddingSettings(), (), WorkerSettings(packs=("wazuh",), **KEEP))

    assert await _keys(app_engine) == {"finished 2", "failed 4"}


async def test_failed_jobs_are_removed_while_removing_finished_ones_fails(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _add_ended_job(owner_engine, "finished", days=100)
    await _add_ended_job(owner_engine, "failed", days=100)

    async def fail_for_finished(*arguments: object, status: str, **options: object) -> int:
        if status == "finished":
            raise RuntimeError("s3cret")
        return await remove_ended_jobs(*arguments, status=status, **options)

    monkeypatch.setattr("knowledge_platform.worker.worker.remove_ended_jobs", fail_for_finished)
    worker = _worker(app_engine, clock=Clock())
    # The loop of the worker logs the first failure and the recovery, so it has to see the error.
    with pytest.raises(RuntimeError):
        await worker.remove_old_jobs()

    assert await _keys(app_engine) == {"finished 100"}
    monkeypatch.undo()
    await _remove_all(worker)
    assert await _keys(app_engine) == set()


async def test_a_job_of_a_kind_that_must_stay_is_not_removed(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "knowledge_platform.worker.worker.ALL_KINDS", ALL_KINDS | {"open_a_ticket"}
    )
    await _add_ended_job(owner_engine, "finished", days=100, kind="open_a_ticket")
    await _remove_all(_worker(app_engine, clock=Clock()))

    assert await _keys(app_engine) == {"finished 100"}


def test_every_kind_of_job_is_marked_as_removable_or_not() -> None:
    # A new kind belongs here too. A job for an outside action must stay: its key prevents a
    # second one, and the key of a removed job can be used again.
    is_removable = {JobKind.READ: True, JobKind.REREAD: True}

    assert set(is_removable) == set(JobKind)
    assert {kind for kind, removable in is_removable.items() if removable} == REMOVABLE_KINDS


def _errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [item.getMessage() for item in caplog.records if item.levelno >= logging.ERROR]


async def _fail_a_job_for_good(engine: AsyncEngine, worker: Worker, clock: Clock) -> None:
    """Let the next scheduled read use all its tries."""
    clock.now += 60
    await worker.add_due_jobs()
    for _ in range(3):
        await _make_jobs_due(engine)
        await worker.run_next_job()


async def test_another_error_and_another_outage_are_logged_again(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock()
    source = Source(problem=TemporaryConnectorError("busy"))
    worker = _worker(app_engine, source, clock=clock)
    for _ in range(2):
        await _fail_a_job_for_good(app_engine, worker, clock)
    # A fault in the connector must not hide behind the outage that came before it.
    source.problem = RuntimeError("s3cret")
    for _ in range(2):
        await _fail_a_job_for_good(app_engine, worker, clock)
    outage, fault = _errors(caplog)
    assert "TemporaryConnectorError: 'busy'" in outage
    assert "RuntimeError at test_worker.py" in fault
    assert "s3cret" not in caplog.text

    caplog.set_level(logging.INFO)
    source.problem = None
    clock.now += 60
    await _run_all(worker)
    source.problem = TemporaryConnectorError("busy")
    await _fail_a_job_for_good(app_engine, worker, clock)
    assert len(_errors(caplog)) == 3
    source.problem = None
    clock.now += 60
    await _run_all(worker)
    counts = [
        message.rpartition(" ")[2] for message in caplog.messages if "reading again" in message
    ]
    assert counts == ["4", "1"]
    worker.stop()
    await worker.run()
    assert "still failing" not in caplog.text


@pytest.mark.parametrize("cause", ["reread", "worker stopped"])
async def test_other_failures_are_logged_during_an_outage_too(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, cause: str
) -> None:
    clock = Clock()
    source = Source(problem=TemporaryConnectorError("busy"))
    worker = _worker(app_engine, source, clock=clock)
    await _fail_a_job_for_good(app_engine, worker, clock)
    caplog.clear()

    if cause == "reread":
        await _ask_for_reread(app_engine, source, remove_missing=False)
    else:
        clock.now += 60
        await worker.add_due_jobs()
        async with app_engine.begin() as connection:
            await claim_job(connection, ALL_KINDS, claim_time=timedelta(minutes=1))
    async with app_engine.begin() as connection:
        left = 1 if cause == "reread" else 0
        await connection.execute(
            update(jobs)
            .where(jobs.c.ended_at.is_(None))
            .values(attempts=jobs.c.max_attempts - left, claimable_at=func.now())
        )
    await worker.run_next_job()

    (error,) = _errors(caplog)
    assert ("The reread failed" if cause == "reread" else "WorkerStopped") in error


async def test_a_refusing_source_is_one_line_with_the_reason_and_the_job(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    source = Source(problem=ConnectorError("login refused"))
    await _run_all(_worker(app_engine, source, clock=Clock()))

    (error,) = _errors(caplog)
    assert "tickets lab: stopped until the worker restarts" in error
    assert "job=1 kind=read_source" in error
    assert "login refused" in error


async def test_failed_jobs_are_counted_in_the_log_when_the_worker_stops_during_an_outage(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    clock = Clock()
    source = Source(problem=TemporaryConnectorError("busy"))
    worker = _worker(app_engine, source, clock=clock)
    for _ in range(2):
        await _fail_a_job_for_good(app_engine, worker, clock)
    worker.stop()
    await worker.run()

    assert "tickets lab: still failing, read jobs that failed for good: 2" in caplog.text


async def _set_attempts_to_the_limit(engine: AsyncEngine, *, left: int) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            update(jobs).values(attempts=jobs.c.max_attempts - left, claimable_at=func.now())
        )


@pytest.mark.parametrize("kind", list(JobKind))
@pytest.mark.parametrize("cause", ["last try", "worker stopped", "refused", "unknown source"])
async def test_every_job_that_fails_is_logged_once(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, kind: JobKind, cause: str
) -> None:
    refused = ConnectorError("login refused")
    source = Source(problem=refused if cause == "refused" else TemporaryConnectorError("busy"))
    enabled = Source(source="mail") if cause == "unknown source" else source
    worker = _worker(app_engine, enabled, clock=Clock())
    async with app_engine.begin() as connection:
        payload = ReadPayload(source=source.source, instance=source.instance)
        await add_read_job(connection, kind, payload, moment=1)
    if cause == "last try":
        # The first try already logged the outage, and the last one must be logged all the same.
        await worker.run_next_job()
        await _set_attempts_to_the_limit(app_engine, left=1)
    elif cause == "worker stopped":
        async with app_engine.begin() as connection:
            await claim_job(connection, ALL_KINDS, claim_time=timedelta(minutes=1))
        await _set_attempts_to_the_limit(app_engine, left=0)
    for _ in range(2):
        await worker.run_next_job()

    assert [state[0] for state in await _job_states(app_engine)] == ["failed"]
    lines = [record for record in caplog.records if f"job=1 kind={kind}" in record.getMessage()]
    assert [line.levelno for line in lines] == [logging.ERROR]


@pytest.mark.parametrize("remove_missing", [True, False])
async def test_the_log_of_a_reread_says_whether_it_removes_what_is_missing(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, remove_missing: bool
) -> None:
    source = Source()
    await _ask_for_reread(app_engine, source, remove_missing=remove_missing)
    with caplog.at_level(logging.INFO):
        await _worker(app_engine, source, clock=Clock()).run_next_job()

    assert f"remove_missing={remove_missing}" in caplog.text


async def _document_titles(engine: AsyncEngine) -> list[str]:
    async with engine.connect() as connection:
        return list(
            await connection.scalars(select(documents.c.title).order_by(documents.c.title))
        )


async def _embed_all(worker: Worker) -> None:
    while await worker.embed_next_document():
        pass


async def _missing(engine: AsyncEngine) -> tuple[int, int]:
    async with engine.connect() as connection:
        counts = await count_missing_embeddings(connection)
    return counts.waiting, counts.failed


@pytest.mark.parametrize(
    "error", [TemporaryEmbeddingError("down"), EmbeddingError("the server runs another model")]
)
async def test_everything_but_the_embeddings_goes_on_without_the_server(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture, error: EmbeddingError
) -> None:
    clock, embedder = Clock(), FakeEmbedder(error=error)
    runbooks, tickets = Source(source="runbooks"), Source()
    worker = _worker(app_engine, runbooks, tickets, clock=clock, embedder=embedder)
    await _run_all(worker)
    await _embed_all(worker)
    clock.now += 60
    runbooks.titles.append("d")
    await _run_all(worker)
    await _embed_all(worker)

    assert await _titles(app_engine) == ["a", "b", "c"]
    assert await _document_titles(app_engine) == ["a", "b", "c", "d"]
    async with app_engine.connect() as connection:
        cursors = await connection.scalars(
            select(connector_positions.c.cursor).order_by(connector_positions.c.source)
        )
        assert list(cursors) == ["4", "3"]
    assert {state[0] for state in await _job_states(app_engine)} == {"finished"}
    assert await _missing(app_engine) == (4, 0)
    (line,) = caplog.messages
    assert str(error) in line

    embedder.error = None
    clock.now += 60
    await _embed_all(worker)

    assert await _missing(app_engine) == (0, 0)


async def test_the_running_worker_adds_embeddings_by_itself_and_stops_cleanly(
    app_engine: AsyncEngine,
) -> None:
    # Left behind by an earlier worker, which had no embedding server.
    down = FakeEmbedder(error=TemporaryEmbeddingError("down"))
    await _run_all(_worker(app_engine, Source(source="runbooks"), clock=Clock(), embedder=down))
    assert await _missing(app_engine) == (3, 0)

    worker = _worker(app_engine, clock=Clock())
    async with asyncio.timeout(RUN_LIMIT_SECONDS):
        running = asyncio.create_task(worker.run())
        while await _missing(app_engine) != (0, 0):  # noqa: ASYNC110 - the worker says nothing
            await asyncio.sleep(0.01)
        worker.stop()
        await running


async def test_a_reread_tries_failed_documents_again_and_a_scheduled_read_does_not(
    app_engine: AsyncEngine,
) -> None:
    source = Source(source="runbooks", titles=["a"])
    clock = Clock()
    worker = _worker(app_engine, source, clock=clock)
    await _run_all(worker)
    async with app_engine.begin() as connection:
        await connection.execute(
            update(documents).values(
                embedding_due_at=None, embedding_tries=1, embedding_error="TextTooLongError"
            )
        )
    # The source gives its item again, as one without a memory of what it gave.
    async with app_engine.begin() as connection:
        await connection.execute(update(connector_positions).values(cursor="0"))
    clock.now += 60
    await _run_all(worker)
    assert await _missing(app_engine) == (0, 1)

    await _ask_for_reread(app_engine, source, remove_missing=False)
    await _run_all(worker)

    assert await _missing(app_engine) == (1, 0)
    await _embed_all(worker)
    assert await _missing(app_engine) == (0, 0)


async def test_the_command_counts_and_names_what_is_missing(
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    source = Source(source="runbooks", titles=["a", "b\nERROR fake", "c", "d"])
    await _run_all(_worker(app_engine, source, clock=Clock()))
    async with app_engine.begin() as connection:
        await connection.execute(
            update(documents)
            .where(documents.c.title.startswith("b"))
            .values(embedding_due_at=None, embedding_tries=1, embedding_error="TextTooLongError")
        )
    caplog.clear()

    # The command starts an event loop of its own.
    monkeypatch.setenv("DATABASE_NAME", app_settings.name)
    assert await asyncio.to_thread(embedding_report.main) == 0

    assert caplog.messages == [
        "Chunks that wait for an embedding: 3",
        "Chunks whose embedding failed for good: 1",
        "Failed: 'runbooks' 'lab' 'b\\nERROR fake' TextTooLongError",
    ]


@pytest.mark.parametrize("failed", [1, 20, 21])
async def test_the_command_says_when_it_leaves_documents_out(
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    failed: int,
) -> None:
    source = Source(source="runbooks", titles=[f"{n:02}" + "x" * 500 for n in range(failed)])
    await _run_all(_worker(app_engine, source, clock=Clock()))
    async with app_engine.begin() as connection:
        await connection.execute(
            update(documents).values(
                embedding_due_at=None, embedding_tries=1, embedding_error="TextTooLongError"
            )
        )
    caplog.set_level(logging.INFO)
    caplog.clear()

    monkeypatch.setenv("DATABASE_NAME", app_settings.name)
    assert await asyncio.to_thread(embedding_report.main) == 0

    listed = [message for message in caplog.messages if message.startswith("Failed:")]
    assert len(listed) == min(failed, 20)
    assert max(map(len, listed)) < 260
    assert ("Only the first 20" in caplog.text) == (failed > 20)


async def test_a_new_access_label_is_saved_while_the_embedding_server_is_down(
    app_engine: AsyncEngine,
) -> None:
    clock, embedder = Clock(), FakeEmbedder()
    source = Source(source="runbooks")
    worker = _worker(app_engine, source, clock=clock, embedder=embedder)
    await _run_all(worker)
    await _embed_all(worker)
    embedder.error = TemporaryEmbeddingError("down")
    source.labels["b"] = "admins"
    # A new item in the same read, which has to wait for its embeddings.
    source.titles.append("d")
    # The source gives its items again.
    async with app_engine.begin() as connection:
        await connection.execute(update(connector_positions).values(cursor="0"))
    clock.now += 60
    await _run_all(worker)
    await _embed_all(worker)

    async with app_engine.connect() as connection:
        labels = await connection.scalars(
            select(documents.c.access_label).order_by(documents.c.title)
        )
        assert list(labels) == ["staff", "admins", "staff", "staff"]
    assert await _missing(app_engine) == (1, 0)


async def test_a_reread_after_a_change_of_model_gives_every_document_new_embeddings(
    app_engine: AsyncEngine,
) -> None:
    source, embedder = Source(source="runbooks"), FakeEmbedder()
    worker = _worker(app_engine, source, clock=Clock(), embedder=embedder)
    await _run_all(worker)
    await _embed_all(worker)
    embedder.model_version = "fake-model@2"
    await _ask_for_reread(app_engine, source, remove_missing=False)

    assert await worker.run_next_job()
    assert await _missing(app_engine) == (3, 0)
    await _embed_all(worker)

    async with app_engine.connect() as connection:
        models = await connection.scalars(select(chunks.c.embedding_model))
        assert list(models) == ["fake-model@2"] * 3


async def test_a_stop_during_a_document_ends_after_the_current_call(
    app_engine: AsyncEngine,
) -> None:
    class StoppingEmbedder(FakeEmbedder):
        async def _answer(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
            worker.stop()
            return await super()._answer(texts)

    def map_long(raw: RawItem) -> Document:
        text = "# A\n\nx\n\n# B\n\nx\n\n# C\n\nx"
        return _map_document(raw).model_copy(update={"text": text})

    embedder = StoppingEmbedder()
    embedder.batch_size = 1
    source = PackSource(source="runbooks", item_type=Document, mapping=map_long)
    readable = ReadableSource(Source(source="runbooks", titles=["a"]), source, 60)
    worker = Worker(app_engine, [readable], embedder, clock=Clock(), poll_seconds=0.01)

    async with asyncio.timeout(RUN_LIMIT_SECONDS):
        await worker.run()

    assert len(embedder.document_calls) == 1
    assert await _missing(app_engine) == (2, 0)


async def test_the_worker_starts_without_the_embedding_server_and_closes_its_client(
    app_engine: AsyncEngine,  # noqa: ARG001 - empties the tables
    app_settings: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    steps = []
    close = EmbeddingClient.aclose

    async def note_run(_worker: Worker) -> None:
        steps.append("run")

    async def note_close(client: EmbeddingClient) -> None:
        steps.append("close")
        await close(client)

    monkeypatch.setattr(Worker, "run", note_run)
    monkeypatch.setattr(EmbeddingClient, "aclose", note_close)

    unreachable = EmbeddingSettings(url="http://127.0.0.1:1")
    await run(app_settings, unreachable, (), WorkerSettings(packs=("wazuh",)))

    assert steps == ["run", "close"]


async def test_a_reader_that_waits_too_long_for_another_one_tries_again(
    app_engine: AsyncEngine, app_settings: DatabaseSettings
) -> None:
    impatient = create_database_engine(
        app_settings.model_copy(update={"statement_timeout_seconds": 1})
    )
    worker = _worker(impatient, Source(source="runbooks"), clock=Clock())
    try:
        async with app_engine.connect() as other:
            # Another reader that is still writing a large page.
            await DatabaseCheckpointStore(other).save("runbooks", "lab", "2", expected=None)
            await worker.add_due_jobs()
            await worker.run_next_job()
            assert await _job_states(app_engine) == [("waiting", 1, "OperationalError")]
            assert await _document_titles(app_engine) == []
        await _make_jobs_due(app_engine)
        await _run_all(worker)
    finally:
        await impatient.dispose()

    assert await _document_titles(app_engine) == ["a", "b", "c"]
    assert await _job_states(app_engine) == [("finished", 2, None)]


async def test_the_client_is_closed_when_the_worker_fails(
    app_settings: DatabaseSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed = []
    close = EmbeddingClient.aclose

    async def fail(_worker: Worker) -> None:
        raise RuntimeError("broken")

    async def note_close(client: EmbeddingClient) -> None:
        closed.append(client)
        await close(client)

    monkeypatch.setattr(Worker, "run", fail)
    monkeypatch.setattr(EmbeddingClient, "aclose", note_close)

    with pytest.raises(RuntimeError, match="broken"):
        await run(app_settings, EmbeddingSettings(), (), WorkerSettings(packs=("wazuh",)))

    assert len(closed) == 1
