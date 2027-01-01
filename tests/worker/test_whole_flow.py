"""The saved samples, from their files through the real worker into the database."""

import asyncio
import os
import shutil
import signal
import sys
import time
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

import psycopg
import pytest
from sqlalchemy import Connection, event, text
from sqlalchemy.ext.asyncio import AsyncEngine
from wazuh_samples import SAMPLES_FOLDER, read_assets

from knowledge_platform.core import Connector, FetchPage
from knowledge_platform.storage import DatabaseSettings, NewJob, add_job
from knowledge_platform.worker.jobs import ALL_KINDS, JobKind, ReadPayload, add_read_job
from knowledge_platform.worker.reread import ask_for_reread
from knowledge_platform.worker.sources import ReadableSource, load_sources
from knowledge_platform.worker.worker import Worker

pytestmark = pytest.mark.anyio

ALERTS, ASSETS = 110, len(read_assets())
SOURCES = 2
ONE_DAY = "86400"
RUN_LIMIT_SECONDS = 60
WEB_SERVER = "machine:web-01"

type Rows = dict[str, list[tuple[object, ...]]]

# Everything that the worker stores, without the row numbers and times that differ in every run.
CONTENT = {
    "records": """
        SELECT source, instance, source_id, kind, title, access_label, occurred_at, fields::text,
            content_hash
        FROM records ORDER BY source, instance, source_id""",
    "positions": "SELECT source, instance, cursor FROM connector_positions ORDER BY 1, 2",
}
# xmin is the transaction that wrote a row, so it shows a row that was written again unchanged.
VERSIONS = {
    "records": "SELECT source_id, id, xmin::text FROM records ORDER BY id",
    "positions": "SELECT source, instance, xmin::text FROM connector_positions ORDER BY 1, 2",
}
DOCUMENTS = {
    "documents": "SELECT source_id, xmin::text, embedding_due_at, embedding_tries FROM documents",
    "chunks": "SELECT passage, xmin::text, embedding::text FROM chunks",
}


async def _read_rows(engine: AsyncEngine, queries: dict[str, str]) -> Rows:
    async with engine.connect() as connection:
        return {
            name: [tuple(row) for row in await connection.execute(text(query))]
            for name, query in queries.items()
        }


def _counts(rows: Rows) -> tuple[int, int]:
    """How many alerts and assets are stored."""
    sources = [row[0] for row in rows["records"]]
    return sources.count("wazuh"), sources.count("assets")


@pytest.fixture
def samples(tmp_path: Path) -> Path:
    """A copy that a test can change, without the test alerts."""
    without_test_alerts = shutil.ignore_patterns("test-alerts")
    return Path(shutil.copytree(SAMPLES_FOLDER, tmp_path / "wazuh", ignore=without_test_alerts))


def _environment(folder: Path) -> dict[str, str]:
    return {
        "ENABLED_PACKS": "wazuh",
        "PACK_WAZUH__ALERTS_INSTANCE": "lab",
        "PACK_WAZUH__ALERTS_FOLDER": str(folder / "alerts"),
        "PACK_WAZUH__FILES_INSTANCE": "repository",
        "PACK_WAZUH__ASSETS_FILE": str(folder / "assets.csv"),
    }


def _worker(
    engine: AsyncEngine,
    sources: Iterable[ReadableSource],
    *,
    minutes_later: int = 0,
) -> Worker:
    """A newly started worker, which reads one source at a time, in a fixed order.

    A later start gets jobs of its own, whatever the real time is.
    """
    return Worker(
        engine,
        sources,
        concurrency=1,
        clock=lambda: 1_800_000_000.0 + 60 * minutes_later,
    )


async def _read_everything(worker: Worker) -> None:
    await worker.add_due_jobs()
    while await worker.run_next_job():
        pass


async def _make_open_work_due(engine: AsyncEngine) -> None:
    """Skip the wait before the next try, and the time that a dead worker still holds its work."""
    async with engine.begin() as connection:
        await connection.execute(
            text("UPDATE jobs SET claimable_at = now() WHERE ended_at IS NULL")
        )


async def _finished_jobs(engine: AsyncEngine) -> int:
    query = text("SELECT count(*) FROM jobs WHERE status = 'finished'")
    async with engine.connect() as connection:
        return await connection.scalar(query) or 0


async def _is_all_work_done(engine: AsyncEngine) -> bool:
    """Every source was read to the end, and no job that this worker knows is open."""
    query = text(
        "SELECT count(DISTINCT payload ->> 'source') FILTER (WHERE status = 'finished'),"
        " count(*) FILTER (WHERE ended_at IS NULL AND kind = ANY(:known)) FROM jobs"
    )
    async with engine.connect() as connection:
        read, still_open = (await connection.execute(query, {"known": list(ALL_KINDS)})).one()
    return read == SOURCES and still_open == 0


async def _run_program(
    engine: AsyncEngine, database: DatabaseSettings, environment: Mapping[str, str]
) -> str:
    """Run `python -m knowledge_platform.worker` until its work is done once. Return its log.

    It gets these settings, those of the database, and nothing else from this process.
    """
    of_database = {
        name: value
        for name, value in os.environ.items()
        if name.startswith("DATABASE_") and not name.endswith(("ADMIN_PASSWORD", "OWNER_PASSWORD"))
    }
    program = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "knowledge_platform.worker",
        # The program goes by the real time, so no source should be due again during the test.
        env={
            **of_database,
            "DATABASE_NAME": database.name,
            "WORKER_INTERVAL_SECONDS": ONE_DAY,
            **environment,
        },
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output = asyncio.create_task(program.communicate())
    try:
        async with asyncio.timeout(RUN_LIMIT_SECONDS):
            while not await _is_all_work_done(engine):
                if output.done():
                    pytest.fail(f"the worker stopped by itself: {output.result()[0].decode()}")
                await asyncio.sleep(0.05)
            program.send_signal(signal.SIGTERM)
            log = (await asyncio.shield(output))[0].decode()
    except TimeoutError:
        program.kill()
        pytest.fail(f"the worker took too long: {(await output)[0].decode()}")
    finally:
        if program.returncode is None:
            program.kill()
            await program.wait()
    assert program.returncode == 0, log
    return log


async def test_one_run_stores_everything_and_a_second_run_changes_no_rows(
    app_engine: AsyncEngine, app_settings: DatabaseSettings, samples: Path
) -> None:
    environment = _environment(samples)
    assert not any("EMBEDDINGS" in name or "RUNBOOKS" in name for name in environment)
    log = await _run_program(app_engine, app_settings, environment)

    assert "The worker started with 2 sources" in log
    content = await _read_rows(app_engine, CONTENT)
    assert _counts(content) == (ALERTS, ASSETS)
    assert len({row[:3] for row in content["records"]}) == ALERTS + ASSETS
    assert [row[0] for row in content["positions"]] == ["assets", "wazuh"]

    versions = await _read_rows(app_engine, VERSIONS)
    # More than one per source when the first run crossed midnight.
    finished = await _finished_jobs(app_engine)
    later = int(time.time()) // 60 + 2
    sources = load_sources(environment)
    await _read_everything(Worker(app_engine, sources, clock=lambda: later * 60.0))

    assert await _finished_jobs(app_engine) == finished + SOURCES
    assert await _read_rows(app_engine, VERSIONS) == versions


# What the example file offered while the worker still read runbooks. The time limit was refused
# by the worker then, and now nothing reads it.
OLD_SETTINGS = {
    "EMBEDDINGS_PORT": "8090",
    "EMBEDDINGS_URL": "http://127.0.0.1:1",
    "EMBEDDINGS_MODEL": "Qwen/Qwen3-Embedding-0.6B",
    "EMBEDDINGS_BATCH_SIZE": "32",
    "EMBEDDINGS_TIMEOUT_SECONDS": "300",
    "PACK_WAZUH__RUNBOOKS_FOLDER": "samples/wazuh/runbooks",
    "WORKER_CONCURRENCY": "2",
    "WORKER_KEEP_FINISHED_DAYS": "7",
    "WORKER_KEEP_FAILED_DAYS": "30",
    "WORKER_SOURCE_INTERVALS": f"runbooks=600,assets={ONE_DAY}",
}


# The kind is invented: no version stored such a job. It stands for any kind this worker lacks.
UNKNOWN_KIND = "embed_document"
JOBS = """
    SELECT kind, status, attempts, last_error FROM jobs
    WHERE payload ->> 'source' = 'runbooks' ORDER BY id"""


@pytest.fixture
async def old_work(owner_engine: AsyncEngine, app_engine: AsyncEngine) -> AsyncIterator[None]:
    """What an older worker left: a runbook that waits for its embedding, and waiting jobs."""
    async with app_engine.begin() as connection:
        await connection.execute(
            text(
                """
                WITH document AS (
                    INSERT INTO documents (source, instance, source_id, kind, title,
                        access_label, updated_at, text, metadata, content_hash, chunks_hash,
                        embedding_due_at)
                    VALUES ('runbooks', 'repository', 'new-account.md', 'runbook', 'New account',
                        'staff', now(), '# New account', '{}', '', '', now())
                    RETURNING id
                )
                INSERT INTO chunks (document_id, passage, section, text, splitting_version)
                SELECT id, 1, 'New account', '# New account', '1' FROM document
                """
            )
        )
        runbooks = ReadPayload(source="runbooks", instance="repository")
        for kind in (JobKind.READ, JobKind.REREAD):
            assert await add_read_job(connection, kind, runbooks, moment=1)
        unknown = NewJob(kind=UNKNOWN_KIND, key="1", payload=runbooks.model_dump(), max_attempts=3)
        assert (await add_job(connection, unknown)).created
    yield
    # The fixtures empty only the tables that the code still has.
    async with owner_engine.begin() as connection:
        await connection.execute(text("TRUNCATE documents CASCADE"))


@pytest.mark.usefixtures("old_work")
async def test_an_install_with_old_settings_documents_and_jobs_still_starts_and_reads(
    app_engine: AsyncEngine, app_settings: DatabaseSettings, samples: Path
) -> None:
    before = await _read_rows(app_engine, DOCUMENTS)
    assert [len(rows) for rows in before.values()] == [1, 1]

    log = await _run_program(app_engine, app_settings, _environment(samples) | OLD_SETTINGS)

    assert _counts(await _read_rows(app_engine, CONTENT)) == (ALERTS, ASSETS)
    assert await _read_rows(app_engine, DOCUMENTS) == before
    assert log.count("the worker does not read runbooks") == 1
    errors = [line for line in log.splitlines() if " ERROR " in line]
    assert len(errors) == 2
    assert all("UnknownSource" in error for error in errors)

    # Each old job for the runbooks failed once, for good. The unknown one was never tried.
    jobs = [
        ("read_source", "failed", 1, "UnknownSource"),
        ("reread_source", "failed", 1, "UnknownSource"),
        (UNKNOWN_KIND, "waiting", 0, None),
    ]
    assert (await _read_rows(app_engine, {"jobs": JOBS}))["jobs"] == jobs
    later = int(time.time()) // 60 + 2
    sources = load_sources(_environment(samples))
    await _read_everything(Worker(app_engine, sources, clock=lambda: later * 60.0))
    assert (await _read_rows(app_engine, {"jobs": JOBS}))["jobs"] == jobs


@dataclass(frozen=True)
class WatchedConnector:
    """A connector that tells the test about every page it gave."""

    connector: Connector
    after_fetch: Callable[[str], None]

    @property
    def source(self) -> str:
        return self.connector.source

    @property
    def instance(self) -> str:
        return self.connector.instance

    async def fetch(self, cursor: str | None) -> FetchPage:
        page = await self.connector.fetch(cursor)
        self.after_fetch(self.source)
        return page


def _kill_this_task() -> None:
    task = asyncio.current_task()
    assert task is not None
    task.cancel()


@dataclass(frozen=True)
class Interruption:
    """Stops the first run while it stores page `page` of `source`, at its first row in `table`."""

    how: str
    source: str
    page: int = 1
    table: str = "records"


INTERRUPTIONS = [
    Interruption("killed", "assets"),
    # The position and the page are saved together, so this must undo the page too.
    Interruption("killed", "assets", table="connector_positions"),
    Interruption("killed", "wazuh", page=2),
    Interruption("connection lost", "assets"),
    Interruption("connection lost", "wazuh", page=2),
    Interruption("stopped", "wazuh"),
]


def _close_connection(connection: Connection, settings: DatabaseSettings) -> None:
    process = connection.connection.driver_connection.info.backend_pid
    with psycopg.connect(
        host=settings.host,
        port=settings.port,
        dbname=settings.name,
        user=settings.account,
        password=settings.password.get_secret_value(),
        connect_timeout=settings.connect_timeout_seconds,
        autocommit=True,
    ) as other:
        # The second argument waits until the process is gone, so the next statement must fail.
        ended = other.execute("SELECT pg_terminate_backend(%s, 5000)", [process]).fetchone()
        assert ended == (True,)


async def _run_and_interrupt(
    engine: AsyncEngine,
    settings: DatabaseSettings,
    folder: Path,
    interruption: Interruption,
) -> None:
    fetched: list[str] = []
    happened: list[Interruption] = []
    workers: list[Worker] = []

    def interrupt(connection: Connection) -> None:
        happened.append(interruption)
        match interruption.how:
            case "killed":
                _kill_this_task()
            case "connection lost":
                _close_connection(connection, settings)
            case "stopped":
                workers[0].stop()

    def before_statement(
        connection: Connection, _cursor: object, statement: str, *_: object
    ) -> None:
        due = fetched.count(interruption.source) == interruption.page and not happened
        if due and f"INSERT INTO {interruption.table} " in statement:
            interrupt(connection)

    sources = [
        replace(source, connector=WatchedConnector(source.connector, fetched.append))
        for source in load_sources(_environment(folder))
    ]
    workers.append(_worker(engine, sources))
    event.listen(engine.sync_engine, "before_cursor_execute", before_statement)
    try:
        if interruption.how == "stopped":
            async with asyncio.timeout(RUN_LIMIT_SECONDS):
                await workers[0].run()
        elif interruption.how == "killed":
            with pytest.raises(asyncio.CancelledError):
                await asyncio.create_task(_read_everything(workers[0]))
        else:
            await _read_everything(workers[0])
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", before_statement)
    assert happened == [interruption]


@pytest.mark.parametrize(
    "interruption",
    INTERRUPTIONS,
    ids=lambda item: f"{item.how}, {item.source} page {item.page}, {item.table}",
)
async def test_a_run_that_was_cut_off_ends_like_a_clean_run(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    samples: Path,
    interruption: Interruption,
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources))
    clean = await _read_rows(app_engine, CONTENT)
    assert _counts(clean) == (ALERTS, ASSETS)
    async with owner_engine.begin() as connection:
        await connection.execute(text("TRUNCATE records, connector_positions, jobs"))

    await _run_and_interrupt(app_engine, app_settings, samples, interruption)

    cut_off = await _read_rows(app_engine, CONTENT)
    positions = {row[0] for row in cut_off["positions"]}
    if interruption.source == "assets":
        assert _counts(cut_off) == (ALERTS, 0)
        assert positions == {"wazuh"}
    else:
        assert 0 < _counts(cut_off)[0] < ALERTS
        assert "wazuh" in positions
    if interruption.how == "stopped":
        assert await _open_job(app_engine, interruption.source) == ("waiting", "WorkerStopping")

    await _make_open_work_due(app_engine)
    await _read_everything(_worker(app_engine, sources, minutes_later=1))

    assert await _read_rows(app_engine, CONTENT) == clean


async def _open_job(engine: AsyncEngine, source: str) -> tuple[str, str | None]:
    query = text(
        "SELECT status, last_error FROM jobs"
        " WHERE ended_at IS NULL AND payload ->> 'source' = :source"
    )
    async with engine.connect() as connection:
        status, error = (await connection.execute(query, {"source": source})).one()
    return status, error


def _remove_asset(folder: Path) -> None:
    file = folder / "assets.csv"
    lines = file.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [line for line in lines if not line.startswith("machine,web-01,")]
    assert len(kept) == len(lines) - 1
    file.write_text("".join(kept), encoding="utf-8")


async def test_a_changed_asset_is_stored_again_and_the_others_stay(
    app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources))
    before = await _read_rows(app_engine, VERSIONS)
    file = samples / "assets.csv"
    old = file.read_text(encoding="utf-8")
    new = old.replace(",Web server,", ",Public web server,")
    assert new != old
    file.write_text(new, encoding="utf-8")

    await _read_everything(_worker(app_engine, sources, minutes_later=1))

    content = await _read_rows(app_engine, CONTENT)
    assert _counts(content) == (ALERTS, ASSETS)
    (asset,) = [row for row in content["records"] if row[2] == WEB_SERVER]
    assert "Public web server" in str(asset[7])
    after = await _read_rows(app_engine, VERSIONS)
    changed = set(after["records"]) - set(before["records"])
    assert {row[0] for row in changed} == {WEB_SERVER}


@pytest.mark.parametrize("remove_missing", [False, True])
async def test_a_reread_removes_an_asset_that_is_gone_only_when_asked(
    app_engine: AsyncEngine, app_settings: DatabaseSettings, samples: Path, remove_missing: bool
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources))
    before = await _read_rows(app_engine, VERSIONS)
    _remove_asset(samples)
    worker = _worker(app_engine, sources, minutes_later=1)
    payload = ReadPayload(source="assets", instance="repository", remove_missing=remove_missing)

    assert await ask_for_reread(app_settings, payload)
    # Without the scheduled read, which would notice the missing row by itself.
    assert await worker.run_next_job()
    assert await _finished_jobs(app_engine) == SOURCES + 1

    after = await _read_rows(app_engine, VERSIONS)
    assert after["records"] == [
        row for row in before["records"] if not (remove_missing and row[0] == WEB_SERVER)
    ]


@pytest.mark.parametrize(
    ("source", "instance"),
    [("wazuh", "lab"), ("assets", "repository")],
)
async def test_a_reread_of_unchanged_files_writes_nothing_again(
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    samples: Path,
    source: str,
    instance: str,
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources))
    before = await _read_rows(app_engine, VERSIONS)

    assert await ask_for_reread(app_settings, ReadPayload(source=source, instance=instance))
    assert await _worker(app_engine, sources).run_next_job()

    assert await _finished_jobs(app_engine) == SOURCES + 1
    after = await _read_rows(app_engine, VERSIONS)
    # The position goes through the pages again, so its row does change.
    assert {**after, "positions": None} == {**before, "positions": None}


async def test_a_scheduled_read_removes_an_asset_that_is_gone(
    app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources))
    _remove_asset(samples)

    await _read_everything(_worker(app_engine, sources, minutes_later=1))

    content = await _read_rows(app_engine, CONTENT)
    assert _counts(content) == (ALERTS, ASSETS - 1)
    assert WEB_SERVER not in {row[2] for row in content["records"]}


async def test_a_run_after_its_old_jobs_were_removed_changes_no_rows(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources))
    before = await _read_rows(app_engine, VERSIONS)
    async with owner_engine.begin() as connection:
        await connection.execute(text("UPDATE jobs SET ended_at = ended_at - interval '8 days'"))
    worker = _worker(app_engine, sources)
    while await worker.remove_old_jobs():
        pass
    assert await _finished_jobs(app_engine) == 0

    # At the same time as the first run, so the jobs get the keys of the removed ones.
    await _read_everything(worker)

    assert await _finished_jobs(app_engine) == SOURCES
    assert await _read_rows(app_engine, VERSIONS) == before
