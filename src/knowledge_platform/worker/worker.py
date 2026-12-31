"""Reads every source at its own interval, through the job table, and adds missing embeddings."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from traceback import extract_tb

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import ReadResult, read_source
from knowledge_platform.core import ConnectorError, PositionMovedError, TemporaryConnectorError
from knowledge_platform.embedding import Embedder
from knowledge_platform.ingestion import DatabasePageStore, EmbeddingMaker
from knowledge_platform.storage import (
    ClaimedJob,
    ClaimLostError,
    JobStatus,
    claim_job,
    describe_database_error,
    extend_claim,
    fail_job,
    fail_used_up_jobs,
    finish_job,
    give_back_job,
    remove_ended_jobs,
    retry_job,
)
from knowledge_platform.worker.jobs import (
    ALL_KINDS,
    REMOVABLE_KINDS,
    JobKind,
    ReadPayload,
    add_read_job,
)
from knowledge_platform.worker.settings import KEEP_FAILED_DAYS, KEEP_FINISHED_DAYS
from knowledge_platform.worker.sources import ReadableSource

# Longer than one fetch can take. Every stored page starts it again.
CLAIM_TIME = timedelta(minutes=5)
FETCH_LIMIT_SECONDS = 120
# A source that asks for no wait still gets one, or its tries are used up at once.
SHORTEST_WAIT_SECONDS = 5.0
LONGEST_WAIT_SECONDS = timedelta(days=1).total_seconds()
POLL_SECONDS = 1.0
MAX_MESSAGE_LENGTH = 300
WAIT_AFTER_FAILURE_SECONDS = 5.0
REMOVE_INTERVAL_SECONDS = 3600
# Small enough to stay far below the time limit of a statement.
REMOVE_BATCH = 1000

logger = logging.getLogger(__name__)


@dataclass
class _State:
    """What this process remembers about one source. A restart forgets it."""

    readable: ReadableSource
    next_check: float | None = None
    stopped: bool = False
    failing: bool = False
    # Of this outage: the scheduled reads that failed for good, and their errors logged so far.
    failed_reads: int = 0
    logged_errors: set[str] = field(default_factory=set)


class Worker:
    """Adds a job for each source that is due, and runs the jobs.

    More than one worker may run: a job belongs to one of them at a time, and a position that
    another reader moved is noticed when the page is saved.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        sources: Iterable[ReadableSource],
        embedder: Embedder,
        *,
        concurrency: int = 2,
        keep_finished_days: int = KEEP_FINISHED_DAYS,
        keep_failed_days: int = KEEP_FAILED_DAYS,
        clock: Callable[[], float] = time.time,
        poll_seconds: float = POLL_SECONDS,
    ) -> None:
        self._engine = engine
        self._embedder = embedder
        self._states = {readable.key: _State(readable) for readable in sources}
        self._concurrency = concurrency
        self._keep = {
            JobStatus.FINISHED: timedelta(days=keep_finished_days),
            JobStatus.FAILED: timedelta(days=keep_failed_days),
        }
        self._next_removal: float | None = None
        self._clock = clock
        self._poll_seconds = poll_seconds
        self._stopping = asyncio.Event()
        self._embedding_maker = EmbeddingMaker(
            engine, embedder, clock=clock, should_stop=self._stopping.is_set
        )

    def stop(self) -> None:
        """Let every reader finish its page, and the current call to the embedder, then end."""
        self._stopping.set()

    async def run(self) -> None:
        async with asyncio.TaskGroup() as group:
            group.create_task(self._repeat("adding jobs", self.add_due_jobs))
            group.create_task(self._repeat("removing old jobs", self.remove_old_jobs))
            group.create_task(self._repeat("adding embeddings", self.embed_next_document))
            for _ in range(self._concurrency):
                group.create_task(self._repeat("running jobs", self.run_next_job))
        for state in self._states.values():
            if state.failed_reads:
                logger.warning(
                    "%s %s: still failing, read jobs that failed for good: %s",
                    *state.readable.key,
                    state.failed_reads,
                )

    async def _repeat(self, what: str, step: Callable[[], Awaitable[bool]]) -> None:
        """Call `step` until the worker stops. It returns True when there may be more to do."""
        failing = False
        while not self._stopping.is_set():
            try:
                wait = 0.0 if await step() else self._poll_seconds
            except Exception as error:  # noqa: BLE001
                # Nothing may end the loop, or the worker would look alive and do nothing.
                if not failing:
                    logger.error("Failed at %s: %s", what, _describe(error))  # noqa: TRY400
                failing = True
                wait = WAIT_AFTER_FAILURE_SECONDS
            else:
                if failing:
                    logger.info("Working again: %s", what)
                failing = False
            await self._sleep(wait)

    async def _sleep(self, seconds: float) -> None:
        try:
            async with asyncio.timeout(seconds):
                await self._stopping.wait()
        except TimeoutError:
            pass

    async def add_due_jobs(self) -> bool:
        """Add a job for every source whose next check has come."""
        for state in self._states.values():
            now = self._clock()
            if state.stopped or (state.next_check is not None and now < state.next_check):
                continue
            interval = state.readable.interval_seconds
            slot = int(now // interval) * interval
            # The first check does not wait for a slot, so a restart always tries at once.
            moment = int(now) if state.next_check is None else slot
            source, instance = state.readable.key
            async with self._engine.begin() as connection:
                await add_read_job(
                    connection,
                    JobKind.READ,
                    ReadPayload(source=source, instance=instance),
                    moment=moment,
                )
            state.next_check = slot + interval
        return False

    async def remove_old_jobs(self) -> bool:
        """Remove one batch of old jobs, once an hour. Returns True when there may be more."""
        now = self._clock()
        if self._next_removal is not None and now < self._next_removal:
            return False
        may_have_more = False
        first_error: Exception | None = None
        for status, age in self._keep.items():
            try:
                async with self._engine.begin() as connection:
                    removed = await remove_ended_jobs(
                        connection,
                        REMOVABLE_KINDS,
                        status=status,
                        older_than=age,
                        limit=REMOVE_BATCH,
                    )
            except Exception as error:  # noqa: BLE001
                # The other status still gets its turn. The error is raised after that.
                first_error = first_error or error
                continue
            if removed:
                logger.info("Removed %s old jobs that are %s", removed, status)
            may_have_more = may_have_more or removed == REMOVE_BATCH
        if first_error is not None:
            raise first_error
        if not may_have_more:
            self._next_removal = now + REMOVE_INTERVAL_SECONDS
        return may_have_more

    async def embed_next_document(self) -> bool:
        """Make the missing embeddings of one document. Returns False when none could be made."""
        return await self._embedding_maker.embed_next_document()

    async def run_next_job(self) -> bool:
        """Run one job. Returns False when none was due."""
        async with self._engine.begin() as connection:
            used_up = await fail_used_up_jobs(connection, ALL_KINDS)
            job = await claim_job(connection, ALL_KINDS, claim_time=CLAIM_TIME)
        for failed in used_up:
            _log_failed_job(failed.job_id, failed.kind, failed.error)
        if job is None:
            return False
        try:
            await self._run(job)
        except ClaimLostError:
            logger.warning("Job %s was taken over by another worker", job.job_id)
        return True

    async def _run(self, job: ClaimedJob) -> None:
        payload = ReadPayload.model_validate(dict(job.payload))
        state = self._states.get((payload.source, payload.instance))
        if state is None:
            logger.warning("Job %s is for a source that is not enabled", job.job_id)
            await self._fail(job, "UnknownSource")
            return
        if state.stopped and job.kind == JobKind.READ:
            # Another worker added it. A reread still runs, because it can repair a bad position.
            await self._fail(job, "SourceStopped")
            return
        try:
            result = await self._read(job, state, payload)
        except PositionMovedError:
            await self._end_after_other_reader(job, state)
        except TemporaryConnectorError as error:
            await self._retry(job, state, error, wait=error.retry_after)
        except ConnectorError as error:
            await self._stop_source(job, state, error)
        except ClaimLostError:
            raise
        except Exception as error:  # noqa: BLE001
            # A fault in a connector or in the database. The next try may work.
            await self._retry(job, state, error, wait=None)
        else:
            await self._end(job, state, payload, result)

    async def _read(self, job: ClaimedJob, state: _State, payload: ReadPayload) -> ReadResult:
        async def keep_claim(connection: AsyncConnection) -> None:
            await extend_claim(connection, job, claim_time=CLAIM_TIME)

        from_start = job.kind == JobKind.REREAD
        return await read_source(
            state.readable.connector,
            state.readable.source,
            DatabasePageStore(
                self._engine,
                embedding_model=self._embedder.model_version,
                keep_claim=keep_claim,
                # Only a person asks for a reread.
                retry_failed_embeddings=from_start,
            ),
            from_start=from_start,
            remove_missing=from_start and payload.remove_missing,
            fetch_limit_seconds=FETCH_LIMIT_SECONDS,
            should_stop=self._stopping.is_set,
        )

    async def _end(
        self, job: ClaimedJob, state: _State, payload: ReadPayload, result: ReadResult
    ) -> None:
        if not result.completed:
            # A reread starts over, because the items it saw are known only to this process.
            async with self._engine.begin() as connection:
                await give_back_job(connection, job, reason="WorkerStopping")
            source, instance = state.readable.key
            logger.info(
                "%s %s: stopped before the end, the job waits for the next start job=%s pages=%s",
                source,
                instance,
                job.job_id,
                result.pages,
            )
            return
        async with self._engine.begin() as connection:
            await finish_job(connection, job)
        source, instance = state.readable.key
        if state.failing:
            logger.info(
                "%s %s: reading again job=%s, read jobs that failed for good: %s",
                source,
                instance,
                job.job_id,
                state.failed_reads,
            )
        state.failing = False
        state.failed_reads = 0
        state.logged_errors.clear()
        is_reread = job.kind == JobKind.REREAD
        changed = result.stored or result.removed or result.skipped
        logger.log(
            logging.INFO if changed or is_reread else logging.DEBUG,
            "%s %s: job=%s pages=%s stored=%s removed=%s skipped=%s%s",
            source,
            instance,
            job.job_id,
            result.pages,
            result.stored,
            result.removed,
            result.skipped,
            # A request that deletes data must be found in the log.
            f" remove_missing={payload.remove_missing}" if is_reread else "",
        )

    async def _end_after_other_reader(self, job: ClaimedJob, state: _State) -> None:
        logger.info("%s %s: another reader was faster job=%s", *state.readable.key, job.job_id)
        if job.kind == JobKind.REREAD:
            await self._try_again(job, state, "PositionMovedError", wait=None)
            return
        async with self._engine.begin() as connection:
            await finish_job(connection, job)

    async def _retry(
        self, job: ClaimedJob, state: _State, error: Exception, *, wait: float | None
    ) -> None:
        # Once per outage, because a source can be down for hours.
        level = logging.DEBUG if state.failing else logging.WARNING
        logger.log(
            level, "%s %s: failed job=%s %s", *state.readable.key, job.job_id, _describe(error)
        )
        state.failing = True
        if wait is not None:
            wait = min(max(wait, SHORTEST_WAIT_SECONDS), LONGEST_WAIT_SECONDS)
            # The next scheduled job must not come earlier than the source asked for.
            state.next_check = max(state.next_check or 0.0, self._clock() + wait)
        await self._try_again(job, state, _error_name(error), wait=wait, detail=_describe(error))

    async def _try_again(
        self,
        job: ClaimedJob,
        state: _State,
        name: str,
        *,
        wait: float | None,
        detail: str | None = None,
    ) -> None:
        """Try the job again later. If this was its last try, the log shows `detail`, or `name`."""
        async with self._engine.begin() as connection:
            status = await retry_job(connection, job, error=name, retry_after=wait)
        if status is not JobStatus.FAILED:
            return
        detail = detail or name
        if job.kind != JobKind.READ:
            _log_failed_job(job.job_id, job.kind, detail)
            return
        # The next scheduled read fails the same way, every few minutes until the outage ends.
        state.failed_reads += 1
        if name in state.logged_errors:
            logger.debug("The read failed again. job=%s kind=%s %s", job.job_id, job.kind, name)
            return
        state.logged_errors.add(name)
        note = "Later ones with this error are only counted, until the source can be read again"
        _log_failed_job(job.job_id, job.kind, f"{detail}. {note}")

    async def _stop_source(self, job: ClaimedJob, state: _State, error: ConnectorError) -> None:
        state.stopped = True
        source, instance = state.readable.key
        stopped = f"{source} {instance}: stopped until the worker restarts"
        # Before the job is saved, or the reason would be lost when the database is away.
        _log_failed_job(job.job_id, job.kind, f"{_describe(error)}. {stopped}")
        async with self._engine.begin() as connection:
            await fail_job(connection, job, error=_error_name(error))

    async def _fail(self, job: ClaimedJob, name: str) -> None:
        async with self._engine.begin() as connection:
            await fail_job(connection, job, error=name)
        _log_failed_job(job.job_id, job.kind, name)


def _log_failed_job(job_id: int, kind: str, error: str) -> None:
    """Say that a job failed for good, because its row is removed later."""
    what = "The reread failed, ask for it again" if kind == JobKind.REREAD else "The read failed"
    logger.error("%s. job=%s kind=%s %s", what, job_id, kind, error)


def _error_name(error: Exception) -> str:
    known = isinstance(error, ConnectorError | SQLAlchemyError)
    return type(error).__name__ if known else "UnexpectedError"


def _describe(error: Exception) -> str:
    """Say what went wrong. Only the messages of a connector are safe to show."""
    if isinstance(error, SQLAlchemyError):
        return describe_database_error(error)
    if isinstance(error, ConnectorError):
        # Quoted, because a file name in it could hold a line break and fake a log line.
        return f"{type(error).__name__}: {str(error)[:MAX_MESSAGE_LENGTH]!r}"
    frames = extract_tb(error.__traceback__)
    place = f" at {Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else ""
    return f"{type(error).__name__}{place}"
