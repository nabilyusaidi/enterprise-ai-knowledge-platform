"""The saved samples, from their files through the real worker into the database."""

import asyncio
import math
import os
import shutil
import signal
import time
from collections.abc import Callable, Iterable
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path

import psycopg
import pytest
from fake_embedder import FakeEmbedder
from sqlalchemy import Connection, event, text
from sqlalchemy.ext.asyncio import AsyncEngine
from wazuh_samples import SAMPLES_FOLDER, read_assets

from knowledge_platform.core import Connector, FetchPage
from knowledge_platform.embedding import (
    EmbeddingSettings,
    TemporaryEmbeddingError,
    load_embedding_settings,
)
from knowledge_platform.ingestion import split_text
from knowledge_platform.storage import DatabaseSettings
from knowledge_platform.worker import __main__ as worker_program
from knowledge_platform.worker.jobs import ReadPayload
from knowledge_platform.worker.reread import ask_for_reread
from knowledge_platform.worker.settings import load_worker_settings
from knowledge_platform.worker.sources import ReadableSource, load_sources
from knowledge_platform.worker.worker import Worker

pytestmark = pytest.mark.anyio

ALERTS, RUNBOOKS, ASSETS = 110, 8, len(read_assets())
SOURCES = 3
ONE_DAY = "86400"
RUN_LIMIT_SECONDS = 60
REAL_MODEL_LIMIT_SECONDS = 180

type Rows = dict[str, list[tuple[object, ...]]]

# Everything that is stored, without the row numbers and times that differ in every run.
CONTENT = {
    "records": """
        SELECT source, instance, source_id, kind, title, access_label, occurred_at, fields::text,
            content_hash
        FROM records ORDER BY source, instance, source_id""",
    "documents": """
        SELECT source, instance, source_id, kind, title, access_label, updated_at, text,
            metadata::text, content_hash, chunks_hash
        FROM documents ORDER BY source, instance, source_id""",
    "chunks": """
        SELECT source_id, passage, section, chunks.text, embedding::text, embedding_model,
            splitting_version
        FROM chunks JOIN documents ON documents.id = document_id ORDER BY source_id, passage""",
    "positions": "SELECT source, instance, cursor FROM connector_positions ORDER BY 1, 2",
}
# xmin is the transaction that wrote a row, so it shows a row that was written again unchanged.
VERSIONS = {
    "records": "SELECT source_id, id, xmin::text FROM records ORDER BY id",
    "documents": "SELECT source_id, id, xmin::text FROM documents ORDER BY id",
    "chunks": """
        SELECT source_id, passage, chunks.xmin::text
        FROM chunks JOIN documents ON documents.id = document_id ORDER BY source_id, passage""",
    "positions": "SELECT source, instance, xmin::text FROM connector_positions ORDER BY 1, 2",
}


async def _read_rows(engine: AsyncEngine, queries: dict[str, str]) -> Rows:
    async with engine.connect() as connection:
        return {
            name: [tuple(row) for row in await connection.execute(text(query))]
            for name, query in queries.items()
        }


def _counts(rows: Rows) -> tuple[int, int, int]:
    """How many alerts, assets and runbooks are stored."""
    sources = [row[0] for row in rows["records"]]
    return sources.count("wazuh"), sources.count("assets"), len(rows["documents"])


def _of_document(rows: Iterable[tuple[object, ...]], source_id: str) -> list[tuple[object, ...]]:
    return [row for row in rows if row[0] == source_id]


@pytest.fixture
def samples(tmp_path: Path) -> Path:
    """A copy that a test can change. The files keep their dates."""
    return Path(shutil.copytree(SAMPLES_FOLDER, tmp_path / "wazuh"))


def _environment(folder: Path) -> dict[str, str]:
    return {
        "ENABLED_PACKS": "wazuh",
        "PACK_WAZUH__ALERTS_INSTANCE": "lab",
        "PACK_WAZUH__ALERTS_FOLDER": str(folder / "alerts"),
        "PACK_WAZUH__FILES_INSTANCE": "repository",
        "PACK_WAZUH__RUNBOOKS_FOLDER": str(folder / "runbooks"),
        "PACK_WAZUH__ASSETS_FILE": str(folder / "assets.csv"),
    }


def _worker(
    engine: AsyncEngine,
    sources: Iterable[ReadableSource],
    embedder: FakeEmbedder,
    *,
    minutes_later: int = 0,
) -> Worker:
    """A newly started worker, which reads one source at a time, in a fixed order.

    A later start gets jobs of its own, whatever the real time is.
    """
    return Worker(
        engine,
        sources,
        embedder,
        concurrency=1,
        clock=lambda: 1_800_000_000.0 + 60 * minutes_later,
    )


async def _read_everything(worker: Worker) -> None:
    await worker.add_due_jobs()
    while await worker.run_next_job():
        pass
    while await worker.embed_next_document():
        pass


async def _make_open_work_due(engine: AsyncEngine) -> None:
    """Skip the wait before the next try, and the time that a dead worker still holds its work."""
    async with engine.begin() as connection:
        await connection.execute(
            text("UPDATE jobs SET claimable_at = now() WHERE ended_at IS NULL")
        )
        await connection.execute(
            text(
                "UPDATE documents SET embedding_due_at = now() WHERE embedding_due_at IS NOT NULL"
            )
        )


async def _waiting_documents(engine: AsyncEngine) -> int:
    query = text("SELECT count(*) FROM documents WHERE embedding_due_at IS NOT NULL")
    async with engine.connect() as connection:
        return await connection.scalar(query) or 0


async def _finished_jobs(engine: AsyncEngine) -> int:
    query = text("SELECT count(*) FROM jobs WHERE status = 'finished'")
    async with engine.connect() as connection:
        return await connection.scalar(query) or 0


async def _sources_read(engine: AsyncEngine) -> int:
    """How many sources were read to the end. A second read of the same source does not count."""
    query = text("SELECT count(DISTINCT payload ->> 'source') FROM jobs WHERE status = 'finished'")
    async with engine.connect() as connection:
        return await connection.scalar(query) or 0


async def _run_program(
    engine: AsyncEngine,
    database: DatabaseSettings,
    folder: Path,
    embeddings: EmbeddingSettings,
    *,
    limit_seconds: float = RUN_LIMIT_SECONDS,
) -> None:
    """Run what `python -m knowledge_platform.worker` runs, until all of its work is done once.

    That is when every source is read and no document waits for an embedding.
    """
    # The program goes by the real time, so no source should be due again during the test.
    environment = _environment(folder) | {"WORKER_INTERVAL_SECONDS": ONE_DAY}
    program = asyncio.create_task(
        worker_program.run(
            database, embeddings, load_sources(environment), load_worker_settings(environment)
        )
    )
    try:
        async with asyncio.timeout(limit_seconds):
            while await _sources_read(engine) < SOURCES or await _waiting_documents(engine):
                # Awaited when it ended early, so the test shows its error.
                if program.done():
                    await program
                    pytest.fail("the worker stopped by itself")
                await asyncio.sleep(0.05)
            os.kill(os.getpid(), signal.SIGTERM)
            await program
    finally:
        program.cancel()


async def test_one_run_stores_everything_and_a_second_run_changes_no_rows(
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    samples: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    embedder = FakeEmbedder()
    monkeypatch.setattr(worker_program, "EmbeddingClient", lambda _settings: nullcontext(embedder))
    await _run_program(app_engine, app_settings, samples, load_embedding_settings({}))

    content = await _read_rows(app_engine, CONTENT)
    assert _counts(content) == (ALERTS, ASSETS, RUNBOOKS)
    assert len({row[:3] for row in content["records"]}) == ALERTS + ASSETS
    texts = {row[2]: row[7] for row in content["documents"]}
    assert [(row[0], row[1], row[3]) for row in content["chunks"]] == [
        (source_id, passage.number, passage.text)
        for source_id, document in sorted(texts.items())
        for passage in split_text(document)
    ]
    assert all(row[4] is not None and row[5] == "fake-model@1" for row in content["chunks"])
    await _check_sections_and_vectors(content)

    versions = await _read_rows(app_engine, VERSIONS)
    embedder.document_calls.clear()
    # More than one per source when the first run crossed midnight.
    finished = await _finished_jobs(app_engine)
    later = int(time.time()) // 60 + 2
    sources = load_sources(_environment(samples))
    await _read_everything(Worker(app_engine, sources, embedder, clock=lambda: later * 60.0))

    assert await _finished_jobs(app_engine) == finished + SOURCES
    assert await _read_rows(app_engine, VERSIONS) == versions
    assert embedder.document_calls == []


async def _check_sections_and_vectors(content: Rows) -> None:
    """Work both out from the runbooks, because comparing runs misses a mistake in every run."""
    titles = {row[2]: str(row[4]) for row in content["documents"]}
    for source_id, _, section, chunk, embedding, *_ in content["chunks"]:
        # Every sample passage starts with its own heading.
        marks, _, heading = str(chunk).splitlines()[0].partition(" ")
        title = titles[source_id]
        assert marks in {"#", "##"}
        assert section == (title if marks == "#" else f"{title} > {heading}")
        # The fake looks at the words only, so the signs between the parts do not matter.
        (expected,) = await FakeEmbedder().embed_documents([f"{section} {chunk}"])
        numbers = [float(number) for number in str(embedding).strip("[]").split(",")]
        assert numbers == pytest.approx(expected, abs=1e-6)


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


class InterruptedEmbedder(FakeEmbedder):
    """Runs `interrupt` before it gives the answer of one call."""

    def __init__(self, *, call: int, interrupt: Callable[[], None]) -> None:
        super().__init__()
        self._call = call
        self._interrupt = interrupt

    async def _answer(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
        embeddings = await super()._answer(texts)
        if len(self.document_calls) == self._call:
            self._interrupt()
            await asyncio.sleep(0)
        return embeddings


def _kill_this_task() -> None:
    task = asyncio.current_task()
    assert task is not None
    task.cancel()


def _server_is_down() -> None:
    raise TemporaryEmbeddingError("no answer")


@dataclass(frozen=True)
class Interruption:
    """Stops the first run while it stores page `page` of `source`, at its first row in `table`.

    Without a table it happens halfway through the calls to the embedder.
    """

    how: str
    source: str
    page: int = 1
    table: str | None = None


INTERRUPTIONS = [
    Interruption("server down", "runbooks"),
    Interruption("killed", "runbooks"),
    Interruption("stopped", "runbooks"),
    Interruption("killed", "runbooks", table="chunks"),
    # The position and the page are saved together, so this must undo the runbooks too.
    Interruption("killed", "runbooks", table="connector_positions"),
    Interruption("killed", "wazuh", page=2, table="records"),
    Interruption("connection lost", "runbooks", table="chunks"),
    Interruption("connection lost", "wazuh", page=2, table="records"),
    Interruption("stopped", "wazuh", page=1, table="records"),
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
    *,
    call: int,
) -> None:
    fetched: list[str] = []
    happened: list[Interruption] = []
    workers: list[Worker] = []

    def interrupt(connection: Connection | None = None) -> None:
        happened.append(interruption)
        match interruption.how:
            case "server down":
                _server_is_down()
            case "killed":
                _kill_this_task()
            case "connection lost":
                assert connection is not None
                _close_connection(connection, settings)
            case "stopped":
                workers[0].stop()

    def before_statement(
        connection: Connection, _cursor: object, statement: str, *_: object
    ) -> None:
        due = fetched.count(interruption.source) == interruption.page and not happened
        if due and f"INSERT INTO {interruption.table} " in statement:
            interrupt(connection)

    embedder = (
        InterruptedEmbedder(call=call, interrupt=interrupt)
        if interruption.table is None
        else FakeEmbedder()
    )
    sources = [
        replace(source, connector=WatchedConnector(source.connector, fetched.append))
        for source in load_sources(_environment(folder))
    ]
    workers.append(_worker(engine, sources, embedder))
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
    ids=lambda item: f"{item.how}, {item.source} page {item.page}, {item.table or 'embedding'}",
)
async def test_a_run_that_was_cut_off_ends_like_a_clean_run(
    owner_engine: AsyncEngine,
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    samples: Path,
    interruption: Interruption,
) -> None:
    sources = load_sources(_environment(samples))
    embedder = FakeEmbedder()
    await _read_everything(_worker(app_engine, sources, embedder))
    clean = await _read_rows(app_engine, CONTENT)
    assert _counts(clean) == (ALERTS, ASSETS, RUNBOOKS)
    async with owner_engine.begin() as connection:
        await connection.execute(
            text("TRUNCATE records, documents, chunks, connector_positions, jobs")
        )

    call = len(embedder.document_calls) // 2
    await _run_and_interrupt(app_engine, app_settings, samples, interruption, call=call)

    cut_off = await _read_rows(app_engine, CONTENT)
    positions = {row[0] for row in cut_off["positions"]}
    if interruption.table is None:
        # The text is stored before the first call to the embedder.
        assert cut_off["documents"] == clean["documents"]
        assert "runbooks" in positions
        embeddings = [row[4] for row in cut_off["chunks"]]
        assert None in embeddings
        assert any(embeddings)
    elif interruption.source == "runbooks":
        assert (cut_off["documents"], cut_off["chunks"]) == ([], [])
        assert "runbooks" not in positions
    else:
        assert 0 < _counts(cut_off)[0] < ALERTS
        assert "wazuh" in positions
    if interruption.how == "stopped" and interruption.table is not None:
        assert await _open_job(app_engine, interruption.source) == ("waiting", "WorkerStopping")

    await _make_open_work_due(app_engine)
    await _read_everything(_worker(app_engine, sources, FakeEmbedder(), minutes_later=1))

    assert await _read_rows(app_engine, CONTENT) == clean


async def _open_job(engine: AsyncEngine, source: str) -> tuple[str, str | None]:
    query = text(
        "SELECT status, last_error FROM jobs"
        " WHERE ended_at IS NULL AND payload ->> 'source' = :source"
    )
    async with engine.connect() as connection:
        status, error = (await connection.execute(query, {"source": source})).one()
    return status, error


async def test_runbooks_change_while_the_embedding_server_is_down(
    app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources, FakeEmbedder()))
    before = await _read_rows(app_engine, CONTENT)
    changed, gone = (samples / "runbooks" / name for name in ("changed-file.md", "new-account.md"))
    changed.write_text(changed.read_text(encoding="utf-8") + "\nA mistake.\n", encoding="utf-8")
    gone.unlink()
    down = FakeEmbedder(error=TemporaryEmbeddingError("no answer"))

    await _read_everything(_worker(app_engine, sources, down, minutes_later=1))

    during = await _read_rows(app_engine, CONTENT)
    assert _counts(during) == (ALERTS, ASSETS, RUNBOOKS - 1)
    assert during["positions"] != before["positions"]
    chunks = _of_document(during["chunks"], changed.name)
    assert "A mistake." in str(chunks[-1][3])
    assert {row[4] for row in chunks} == {None}
    assert [row for row in during["chunks"] if row[0] != changed.name] == [
        row for row in before["chunks"] if row[0] not in {changed.name, gone.name}
    ]

    for file in (changed, gone):
        shutil.copy2(SAMPLES_FOLDER / "runbooks" / file.name, file)
    await _read_everything(_worker(app_engine, sources, FakeEmbedder(), minutes_later=2))

    after = await _read_rows(app_engine, CONTENT)
    # The position lists the file that came back last.
    assert {**after, "positions": None} == {**before, "positions": None}


async def test_a_changed_runbook_gets_new_chunks_and_the_others_stay(
    app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources, FakeEmbedder()))
    before = await _read_rows(app_engine, VERSIONS)
    file = samples / "runbooks" / "new-account.md"
    file.write_text(
        file.read_text(encoding="utf-8") + "\n## Afterwards\n\nWrite down who asked for it.\n",
        encoding="utf-8",
    )
    embedder = FakeEmbedder()

    await _read_everything(_worker(app_engine, sources, embedder, minutes_later=1))

    content = await _read_rows(app_engine, CONTENT)
    after = await _read_rows(app_engine, VERSIONS)
    (document,) = [row for row in content["documents"] if row[2] == file.name]
    passages = split_text(str(document[7]))
    assert [(row[1], row[3]) for row in _of_document(content["chunks"], file.name)] == [
        (passage.number, passage.text) for passage in passages
    ]
    assert "Write down who asked for it." in passages[-1].text
    old = {row[2] for row in _of_document(before["chunks"], file.name)}
    new = {row[2] for row in _of_document(after["chunks"], file.name)}
    assert old.isdisjoint(new)
    assert sum(map(len, embedder.document_calls)) == len(passages)
    assert after["records"] == before["records"]
    for table in ("documents", "chunks"):
        assert [row for row in after[table] if row[0] != file.name] == [
            row for row in before[table] if row[0] != file.name
        ]


@pytest.mark.parametrize("remove_missing", [False, True])
async def test_a_reread_removes_a_runbook_that_is_gone_only_when_asked(
    app_engine: AsyncEngine, app_settings: DatabaseSettings, samples: Path, remove_missing: bool
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources, FakeEmbedder()))
    before = await _read_rows(app_engine, VERSIONS)
    (samples / "runbooks" / "new-account.md").unlink()
    embedder = FakeEmbedder()
    worker = _worker(app_engine, sources, embedder, minutes_later=1)
    payload = ReadPayload(source="runbooks", instance="repository", remove_missing=remove_missing)

    assert await ask_for_reread(app_settings, payload)
    # Without the scheduled read, which would notice the missing file by itself.
    assert await worker.run_next_job()
    assert await _finished_jobs(app_engine) == SOURCES + 1

    after = await _read_rows(app_engine, VERSIONS)
    for table in ("records", "documents", "chunks"):
        expected = [
            row for row in before[table] if not (remove_missing and row[0] == "new-account.md")
        ]
        assert after[table] == expected
    assert embedder.document_calls == []


@pytest.mark.parametrize(
    ("source", "instance"),
    [("wazuh", "lab"), ("runbooks", "repository"), ("assets", "repository")],
)
async def test_a_reread_of_unchanged_files_writes_nothing_again(
    app_engine: AsyncEngine,
    app_settings: DatabaseSettings,
    samples: Path,
    source: str,
    instance: str,
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources, FakeEmbedder()))
    before = await _read_rows(app_engine, VERSIONS)
    embedder = FakeEmbedder()

    assert await ask_for_reread(app_settings, ReadPayload(source=source, instance=instance))
    assert await _worker(app_engine, sources, embedder).run_next_job()

    assert await _finished_jobs(app_engine) == SOURCES + 1
    after = await _read_rows(app_engine, VERSIONS)
    # The position goes through the pages again, so its row does change.
    assert {**after, "positions": None} == {**before, "positions": None}
    assert embedder.document_calls == []


async def test_a_scheduled_read_removes_a_runbook_that_is_gone(
    app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources, FakeEmbedder()))
    (samples / "runbooks" / "new-account.md").unlink()

    await _read_everything(_worker(app_engine, sources, FakeEmbedder(), minutes_later=1))

    content = await _read_rows(app_engine, CONTENT)
    assert _counts(content) == (ALERTS, ASSETS, RUNBOOKS - 1)
    assert _of_document(content["chunks"], "new-account.md") == []


async def test_a_run_after_its_old_jobs_were_removed_changes_no_rows(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, samples: Path
) -> None:
    sources = load_sources(_environment(samples))
    await _read_everything(_worker(app_engine, sources, FakeEmbedder()))
    before = await _read_rows(app_engine, VERSIONS)
    async with owner_engine.begin() as connection:
        await connection.execute(text("UPDATE jobs SET ended_at = ended_at - interval '8 days'"))
    embedder = FakeEmbedder()
    worker = _worker(app_engine, sources, embedder)
    while await worker.remove_old_jobs():
        pass
    assert await _finished_jobs(app_engine) == 0

    # At the same time as the first run, so the jobs get the keys of the removed ones.
    await _read_everything(worker)

    assert await _finished_jobs(app_engine) == SOURCES
    assert await _read_rows(app_engine, VERSIONS) == before
    assert embedder.document_calls == []


@pytest.mark.skipif(
    os.environ.get("TEST_REAL_EMBEDDINGS") != "1",
    reason="needs the embedding server, set TEST_REAL_EMBEDDINGS=1 to run it",
)
async def test_the_real_model_embeds_every_runbook_chunk(
    app_engine: AsyncEngine, app_settings: DatabaseSettings, samples: Path
) -> None:
    embeddings = load_embedding_settings(os.environ)
    await _run_program(
        app_engine, app_settings, samples, embeddings, limit_seconds=REAL_MODEL_LIMIT_SECONDS
    )

    content = await _read_rows(app_engine, CONTENT)
    assert _counts(content) == (ALERTS, ASSETS, RUNBOOKS)
    assert {row[0] for row in content["chunks"]} == {row[2] for row in content["documents"]}
    for row in content["chunks"]:
        numbers = [float(number) for number in str(row[4]).strip("[]").split(",")]
        assert len(numbers) == embeddings.model.dimensions
        assert math.hypot(*numbers) == pytest.approx(1, abs=1e-4)
        assert row[5] == embeddings.model.version
