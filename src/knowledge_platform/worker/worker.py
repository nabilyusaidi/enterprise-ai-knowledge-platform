"""Reads every source at its own interval, through the job table."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from traceback import extract_tb

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.connectors import ReadResult, read_source
from knowledge_platform.core import ConnectorError, PositionMovedError, TemporaryConnectorError
from knowledge_platform.ingestion import DatabasePageStore
from knowledge_platform.storage import (
    ClaimedJob,
    ClaimLostError,
    JobStatus,
    claim_job,
    describe_database_error,
    extend_claim,
    fail_job,
    finish_job,
    retry_job,
)
from knowledge_platform.worker.jobs import ALL_KINDS, JobKind, ReadPayload, add_read_job
from knowledge_platform.worker.sources import ReadableSource

# Longer than one fetch and one page can take. Every stored page starts it again.
CLAIM_TIME = timedelta(minutes=5)
FETCH_LIMIT_SECONDS = 120
# A source that asks for no wait still gets one, or its tries are used up at once.
SHORTEST_WAIT_SECONDS = 5.0
LONGEST_WAIT_SECONDS = timedelta(days=1).total_seconds()
POLL_SECONDS = 1.0
MAX_MESSAGE_LENGTH = 300
WAIT_AFTER_FAILURE_SECONDS = 5.0

logger = logging.getLogger(__name__)


@dataclass
class _State:
    """What this process remembers about one source. A restart forgets it."""

    readable: ReadableSource
    next_check: float | None = None
    stopped: bool = False
    failing: bool = False


class Worker:
    """Adds a job for each source that is due, and runs the jobs.

    More than one worker may run: a job belongs to one of them at a time, and a position that
    another reader moved is noticed when the page is saved.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        sources: Iterable[ReadableSource],
        *,
        concurrency: int = 2,
        clock: Callable[[], float] = time.time,
        poll_seconds: float = POLL_SECONDS,
    ) -> None:
        self._engine = engine
        self._states = {readable.key: _State(readable) for readable in sources}
        self._concurrency = concurrency
        self._clock = clock
        self._poll_seconds = poll_seconds
        self._stopping = asyncio.Event()

    def stop(self) -> None:
        """Let every reader finish its page, then end `run`."""
        self._stopping.set()

    async def run(self) -> None:
        async with asyncio.TaskGroup() as group:
            group.create_task(self._repeat("adding jobs", self.add_due_jobs))
            for _ in range(self._concurrency):
                group.create_task(self._repeat("running jobs", self.run_next_job))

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

    async def run_next_job(self) -> bool:
        """Run one job. Returns False when none was due."""
        async with self._engine.begin() as connection:
            job = await claim_job(connection, ALL_KINDS, claim_time=CLAIM_TIME)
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
            await self._end(job, state, result)

    async def _read(self, job: ClaimedJob, state: _State, payload: ReadPayload) -> ReadResult:
        async def keep_claim(connection: AsyncConnection) -> None:
            await extend_claim(connection, job, claim_time=CLAIM_TIME)

        from_start = job.kind == JobKind.REREAD
        return await read_source(
            state.readable.connector,
            state.readable.source,
            DatabasePageStore(self._engine, keep_claim=keep_claim),
            from_start=from_start,
            remove_missing=from_start and payload.remove_missing,
            fetch_limit_seconds=FETCH_LIMIT_SECONDS,
            should_stop=self._stopping.is_set,
        )

    async def _end(self, job: ClaimedJob, state: _State, result: ReadResult) -> None:
        if not result.completed and job.kind == JobKind.REREAD:
            # A reread starts over, because the items it saw are known only to this process.
            await self._try_again(job, "WorkerStopping", wait=0.0)
            return
        async with self._engine.begin() as connection:
            await finish_job(connection, job)
        source, instance = state.readable.key
        if state.failing:
            logger.info("%s %s: reading again job=%s", source, instance, job.job_id)
        state.failing = False
        changed = result.stored or result.removed or result.skipped
        logger.log(
            logging.INFO if changed or job.kind == JobKind.REREAD else logging.DEBUG,
            "%s %s: job=%s pages=%s stored=%s removed=%s skipped=%s",
            source,
            instance,
            job.job_id,
            result.pages,
            result.stored,
            result.removed,
            result.skipped,
        )

    async def _end_after_other_reader(self, job: ClaimedJob, state: _State) -> None:
        logger.info("%s %s: another reader was faster job=%s", *state.readable.key, job.job_id)
        if job.kind == JobKind.REREAD:
            await self._try_again(job, "PositionMovedError", wait=None)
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
        await self._try_again(job, _error_name(error), wait=wait)

    async def _try_again(self, job: ClaimedJob, name: str, *, wait: float | None) -> None:
        async with self._engine.begin() as connection:
            status = await retry_job(connection, job, error=name, retry_after=wait)
        if status is JobStatus.FAILED and job.kind == JobKind.REREAD:
            logger.error("The reread failed, ask for it again. job=%s %s", job.job_id, name)

    async def _stop_source(self, job: ClaimedJob, state: _State, error: ConnectorError) -> None:
        state.stopped = True
        logger.error(
            "%s %s: stopped until the worker restarts job=%s %s",
            *state.readable.key,
            job.job_id,
            _describe(error),
        )
        await self._fail(job, _error_name(error))

    async def _fail(self, job: ClaimedJob, name: str) -> None:
        async with self._engine.begin() as connection:
            await fail_job(connection, job, error=name)


def _error_name(error: Exception) -> str:
    known = isinstance(error, ConnectorError | SQLAlchemyError)
    return type(error).__name__ if known else "UnexpectedError"


def _describe(error: Exception) -> str:
    """Say what went wrong. Only a connector's own message is safe to show."""
    if isinstance(error, SQLAlchemyError):
        return describe_database_error(error)
    if isinstance(error, ConnectorError):
        # Quoted, because a file name in it could hold a line break and fake a log line.
        return f"{type(error).__name__}: {str(error)[:MAX_MESSAGE_LENGTH]!r}"
    frames = extract_tb(error.__traceback__)
    place = f" at {Path(frames[-1].filename).name}:{frames[-1].lineno}" if frames else ""
    return f"{type(error).__name__}{place}"
