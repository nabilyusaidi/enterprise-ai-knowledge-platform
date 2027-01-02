"""Reads saved evidence from a real database, and asks a source in memory or a pretend Wazuh."""

import asyncio
import json
import logging
import re
import time
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid7

import httpx2
import pytest
from attached_errors import text_of_error_and_attached
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine
from wazuh_samples import RAW_ALERTS, map_alert

import knowledge_platform
from knowledge_platform.core import (
    RawItem,
    Record,
    RecordEvidence,
    RetrievalError,
    SavedItem,
    SourceRef,
    SourceState,
    TemporaryRetrievalError,
)
from knowledge_platform.packs.wazuh import AlertSearch, Indexer, IndexerSettings, WazuhLogin
from knowledge_platform.packs.wazuh.alert_search import MAX_FETCHED_IDS
from knowledge_platform.retrieval import (
    MAX_EVIDENCE,
    CheckedEvidence,
    EvidenceState,
    read_saved_evidence,
)
from knowledge_platform.storage import (
    DatabaseSettings,
    NewEvidence,
    create_database_engine,
    hash_source_item,
    save_evidence,
)

pytestmark = pytest.mark.anyio

SOC = frozenset({"soc"})
BY_LABEL = frozenset({"assets"})
PRIVATE = "private-log-line"
READ_AT = datetime(2027, 1, 1, 3, tzinfo=UTC)
SHORT = timedelta(seconds=0.5)


class Source:
    """Answers for the source `wazuh` with the states it was given, and counts the questions."""

    source = "wazuh"

    def __init__(self, answer: object = SourceState.UNCHANGED) -> None:
        self.asked: list[tuple[SavedItem, ...]] = []
        self._answer = answer

    async def check_saved(self, items: Iterable[SavedItem]) -> Mapping[SavedItem, SourceState]:
        self.asked.append(tuple(items))
        if isinstance(self._answer, Exception):
            raise self._answer
        if callable(self._answer):
            return self._answer(self.asked[-1])
        return dict.fromkeys(self.asked[-1], self._answer)


class SilentSource(Source):
    def __init__(self) -> None:
        super().__init__()
        self.was_asked = asyncio.Event()

    async def check_saved(self, items: Iterable[SavedItem]) -> Mapping[SavedItem, SourceState]:
        self.asked.append(tuple(items))
        self.was_asked.set()
        await asyncio.sleep(60)
        raise AssertionError("the time limit did not stop the question")


class PretendWazuh:
    """Holds the alerts that one person may read, and finds them by their ids."""

    def __init__(self, *alerts: Mapping[str, object], status: int = 200) -> None:
        self.requests = 0
        self._alerts = alerts
        self._status = status

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests += 1
        ((condition,),) = json.loads(request.content)["query"]["bool"].values()
        hits = [
            {"_index": "wazuh-alerts-1", "_id": f"doc{number}", "_source": alert}
            for number, alert in enumerate(self._alerts)
            if alert["id"] in condition["terms"]["id"]
        ]
        answer = {
            "timed_out": False,
            "_shards": {"failed": 0},
            "hits": {"total": {"value": len(hits), "relation": "eq"}, "hits": hits},
        }

        async def content() -> AsyncIterator[bytes]:
            yield json.dumps(answer if self._status == httpx2.codes.OK else PRIVATE).encode()

        return httpx2.Response(self._status, content=content())


def as_person(server: Callable[[httpx2.Request], httpx2.Response]) -> AlertSearch:
    settings = IndexerSettings(
        url="https://indexer:9200", instance="lab", certificate_authority="ca.pem"
    )
    login = WazuhLogin(name="analyst", password="invented")  # noqa: S106
    return AlertSearch(Indexer(settings, login, transport=httpx2.MockTransport(server)))


def evidence(number: int = 1, *, source: str = "wazuh", label: str = "soc") -> NewEvidence:
    ref = SourceRef(source=source, instance="lab", source_id=str(number))
    return NewEvidence(
        evidence=RecordEvidence(
            record=Record(
                ref=ref, kind="thing", title=PRIVATE, access_label=label, occurred_at=None
            )
        ),
        source_hash=hash_source_item(RawItem(ref=ref, payload={"text": PRIVATE})),
        read_at=READ_AT,
    )


def alert_evidence(alert: Mapping[str, object]) -> NewEvidence:
    record = map_alert(alert)
    return NewEvidence(
        evidence=RecordEvidence(record=record),
        source_hash=hash_source_item(RawItem(ref=record.ref, payload=alert)),
        read_at=READ_AT,
    )


async def save(engine: AsyncEngine, *items: NewEvidence) -> tuple[UUID, ...]:
    async with engine.begin() as connection:
        return await save_evidence(connection, items)


async def damage(engine: AsyncEngine, evidence_id: UUID) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            text("UPDATE saved_evidence SET copy_json = copy_json || ' ' WHERE id = :id"),
            {"id": evidence_id},
        )


async def read(
    engine: AsyncEngine, checker: object, *evidence_ids: UUID, **changes: object
) -> tuple[CheckedEvidence, ...]:
    values = {"access_labels": SOC, "sources_by_label": BY_LABEL} | changes
    return await read_saved_evidence(engine, evidence_ids, checker, **values)


def states(found: Iterable[CheckedEvidence]) -> list[EvidenceState]:
    return [item.state for item in found]


# With the real search for alerts, and a pretend Wazuh


async def test_a_person_with_access_reads_the_saved_copy(app_engine: AsyncEngine) -> None:
    alert = RAW_ALERTS[0]
    saved = alert_evidence(alert)
    (evidence_id,) = await save(app_engine, saved)

    (found,) = await read(app_engine, as_person(PretendWazuh(alert)), evidence_id)

    assert (found.evidence_id, found.state) == (evidence_id, EvidenceState.UNCHANGED)
    assert found.can_be_read
    assert found.saved.evidence == saved.evidence


async def test_a_person_without_access_gets_nothing_of_a_hidden_or_deleted_alert(
    app_engine: AsyncEngine, caplog: pytest.LogCaptureFixture
) -> None:
    """Wazuh gives the same answer for both."""
    alert = RAW_ALERTS[0] | {"full_log": PRIVATE}
    (evidence_id,) = await save(app_engine, alert_evidence(alert))

    with caplog.at_level(logging.DEBUG):
        (found,) = await read(app_engine, as_person(PretendWazuh()), evidence_id)

    assert found == CheckedEvidence(
        evidence_id=evidence_id, state=EvidenceState.NOT_CONFIRMED, saved=None
    )
    assert not found.can_be_read
    assert PRIVATE not in found.model_dump_json() + repr(found) + caplog.text


async def test_another_hash_under_the_same_id_is_hidden(app_engine: AsyncEngine) -> None:
    """The alert can have changed, or it is another one and the saved one is now restricted."""
    alert = RAW_ALERTS[0]
    (evidence_id,) = await save(app_engine, alert_evidence(alert))
    wazuh = PretendWazuh(alert | {"full_log": "another line"})

    (found,) = await read(app_engine, as_person(wazuh), evidence_id)

    assert (found.state, found.saved) == (EvidenceState.NOT_CONFIRMED, None)


async def test_wazuh_is_asked_once_for_a_whole_page(
    app_engine: AsyncEngine, owner_engine: AsyncEngine
) -> None:
    alerts = [RAW_ALERTS[0] | {"id": f"1790000000.{number}"} for number in range(MAX_EVIDENCE - 1)]
    ids = await save(app_engine, *map(alert_evidence, alerts), evidence(source="assets"))
    await damage(owner_engine, ids[0])
    wazuh = PretendWazuh(*alerts[10:])

    found = await read(app_engine, as_person(wazuh), *reversed(ids), *ids)

    assert wazuh.requests == 1
    assert [item.evidence_id for item in found] == list(reversed(ids))
    assert states(found) == [
        EvidenceState.NOT_COMPARED,
        *[EvidenceState.UNCHANGED] * (len(alerts) - 10),
        *[EvidenceState.NOT_CONFIRMED] * 9,
        EvidenceState.DAMAGED,
    ]


@pytest.mark.parametrize(
    ("status", "state"),
    [
        (401, EvidenceState.CHECK_FAILED),
        (403, EvidenceState.CHECK_FAILED),
        (503, EvidenceState.NO_ANSWER),
    ],
)
async def test_a_wazuh_that_refuses_shows_nothing(
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    status: int,
    state: EvidenceState,
) -> None:
    alert = RAW_ALERTS[0] | {"full_log": PRIVATE}
    ids = await save(app_engine, alert_evidence(alert), evidence(source="assets"))

    with caplog.at_level(logging.DEBUG):
        alerts, asset = await read(app_engine, as_person(PretendWazuh(status=status)), *ids)

    assert (alerts.state, alerts.saved) == (state, None)
    assert asset.can_be_read
    assert "Saved evidence could not be checked" in caplog.text
    assert PRIVATE not in caplog.text


def test_no_other_code_loads_saved_evidence() -> None:
    """A second way could show a copy without asking its source."""
    package = Path(knowledge_platform.__file__).parent
    users = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if re.search(
            r"\bload_evidence\b|(import|select|FROM) saved_evidence\b", path.read_text("utf-8")
        )
    }

    assert users == {
        "storage/evidence.py",
        "storage/__init__.py",
        "retrieval/saved_evidence.py",
    }


def test_a_full_page_fits_in_one_request_to_wazuh() -> None:
    assert MAX_EVIDENCE <= MAX_FETCHED_IDS


# With a source in memory


async def test_a_source_that_is_certain_can_say_that_an_item_changed(
    app_engine: AsyncEngine,
) -> None:
    (evidence_id,) = await save(app_engine, evidence())

    (found,) = await read(app_engine, Source(SourceState.CHANGED), evidence_id)

    assert found.state is EvidenceState.CHANGED
    assert found.saved.evidence == evidence().evidence


async def test_the_source_is_asked_for_the_saved_hash_of_its_own_items_only(
    app_engine: AsyncEngine,
) -> None:
    wanted = evidence()
    ids = await save(app_engine, wanted, evidence(source="assets"), evidence(source="tickets"))
    source = Source()

    found = await read(app_engine, source, *ids)

    item = SavedItem(ref=wanted.evidence.record.ref, source_hash=wanted.source_hash)
    assert source.asked == [(item,)]
    # Nobody can be asked about the last one, and nothing says that its label is enough.
    assert states(found) == [
        EvidenceState.UNCHANGED,
        EvidenceState.NOT_COMPARED,
        EvidenceState.CHECK_FAILED,
    ]
    assert found[2].saved is None


async def test_the_source_is_not_asked_when_nothing_needs_it(app_engine: AsyncEngine) -> None:
    (asset, hidden) = await save(
        app_engine, evidence(source="assets"), evidence(source="assets", label="hr")
    )
    source, unknown = Source(), uuid7()

    found = await read(app_engine, source, asset, hidden, unknown)

    assert states(found) == [
        EvidenceState.NOT_COMPARED,
        EvidenceState.NOT_CONFIRMED,
        EvidenceState.NOT_CONFIRMED,
    ]
    assert await read(app_engine, source) == ()
    assert source.asked == []


async def test_an_alert_with_another_label_is_hidden_whatever_the_source_says(
    app_engine: AsyncEngine,
) -> None:
    (evidence_id,) = await save(app_engine, evidence(label="hr"))
    source = Source()

    (found,) = await read(app_engine, source, evidence_id)

    assert (found.state, found.saved) == (EvidenceState.NOT_CONFIRMED, None)
    assert source.asked == []


async def test_a_damaged_copy_does_not_stop_the_rest(
    app_engine: AsyncEngine, owner_engine: AsyncEngine
) -> None:
    first, broken, last = await save(app_engine, evidence(1), evidence(2), evidence(3))
    await damage(owner_engine, broken)

    found = await read(app_engine, Source(), first, broken, last)

    assert states(found) == [
        EvidenceState.UNCHANGED,
        EvidenceState.DAMAGED,
        EvidenceState.UNCHANGED,
    ]
    assert found[1].saved is None


@pytest.mark.parametrize(
    ("answer", "state"),
    [
        (TemporaryRetrievalError(PRIVATE), EvidenceState.NO_ANSWER),
        (TimeoutError(PRIVATE), EvidenceState.NO_ANSWER),
        (RetrievalError(PRIVATE), EvidenceState.CHECK_FAILED),
        (RuntimeError(PRIVATE), EvidenceState.CHECK_FAILED),
        (lambda items: {}, EvidenceState.CHECK_FAILED),
        (lambda items: {items[0]: SourceState.UNCHANGED}, EvidenceState.CHECK_FAILED),
        (lambda items: dict.fromkeys(items, True), EvidenceState.CHECK_FAILED),
        (lambda items: dict.fromkeys(items), EvidenceState.CHECK_FAILED),
        (lambda items: [SourceState.UNCHANGED, SourceState.UNCHANGED], EvidenceState.CHECK_FAILED),
        (lambda items: None, EvidenceState.CHECK_FAILED),
    ],
)
async def test_a_question_that_fails_hides_all_it_was_about(
    app_engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    answer: object,
    state: EvidenceState,
) -> None:
    ids = await save(app_engine, evidence(1), evidence(2))

    with caplog.at_level(logging.DEBUG):
        found = await read(app_engine, Source(answer), *ids)

    assert [(item.state, item.saved) for item in found] == [(state, None)] * 2
    assert "Saved evidence could not be checked" in caplog.text
    assert PRIVATE not in caplog.text


async def test_a_source_that_does_not_answer_is_stopped_by_the_time_limit(
    app_engine: AsyncEngine,
) -> None:
    alert, asset = await save(app_engine, evidence(), evidence(source="assets"))
    source = SilentSource()
    started = time.monotonic()

    found = await read(app_engine, source, alert, asset, time_limit=SHORT)

    assert time.monotonic() - started < 10
    assert len(source.asked) == 1
    assert states(found) == [EvidenceState.NO_ANSWER, EvidenceState.NOT_COMPARED]


async def test_a_stop_is_passed_on(app_engine: AsyncEngine) -> None:
    ids = await save(app_engine, evidence())
    source = SilentSource()
    task = asyncio.create_task(read(app_engine, source, *ids))
    async with asyncio.timeout(10):
        await source.was_asked.wait()

    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task


async def test_the_database_connection_is_free_while_the_source_is_asked(
    app_settings: DatabaseSettings, app_engine: AsyncEngine
) -> None:
    (evidence_id,) = await save(app_engine, evidence())
    engine = create_database_engine(app_settings.model_copy(update={"pool_size": 1}))
    in_use = []

    def answer(items: tuple[SavedItem, ...]) -> Mapping[SavedItem, SourceState]:
        in_use.append(engine.pool.checkedout())
        return dict.fromkeys(items, SourceState.UNCHANGED)

    try:
        await read(engine, Source(answer), evidence_id)
    finally:
        await engine.dispose()

    assert in_use == [0]


async def test_the_source_gets_only_the_time_that_the_database_left(
    app_engine: AsyncEngine, owner_engine: AsyncEngine
) -> None:
    (evidence_id,) = await save(app_engine, evidence())
    limit, locked_seconds = timedelta(seconds=2), 1.2
    source = SilentSource()
    async with owner_engine.begin() as connection:
        await connection.execute(text("LOCK TABLE saved_evidence IN ACCESS EXCLUSIVE MODE"))
        task = asyncio.create_task(read(app_engine, source, evidence_id, time_limit=limit))
        await asyncio.sleep(locked_seconds)
        assert not source.was_asked.is_set()
    await source.was_asked.wait()
    asked_at = time.monotonic()

    (found,) = await task

    assert found.state is EvidenceState.NO_ANSWER
    # With a limit of its own, the source would get 2 seconds.
    assert time.monotonic() - asked_at < 1.5


async def test_a_database_that_is_locked_is_stopped_by_the_time_limit(
    app_engine: AsyncEngine, owner_engine: AsyncEngine
) -> None:
    (evidence_id,) = await save(app_engine, evidence())
    source = Source()
    async with owner_engine.begin() as connection:
        await connection.execute(text("LOCK TABLE saved_evidence IN ACCESS EXCLUSIVE MODE"))
        started = time.monotonic()
        with pytest.raises(TemporaryRetrievalError) as caught:
            await read(app_engine, source, evidence_id, time_limit=SHORT)

    assert time.monotonic() - started < 10
    assert source.asked == []
    assert caught.value.__context__ is None


async def test_a_database_that_cannot_be_reached_is_an_error_without_details(
    app_settings: DatabaseSettings,
) -> None:
    settings = app_settings.model_copy(update={"port": 1})
    engine = create_database_engine(settings)
    try:
        with pytest.raises(TemporaryRetrievalError) as caught:
            await read(engine, Source(), uuid7())
    finally:
        await engine.dispose()

    shown = text_of_error_and_attached(caught.value)
    assert settings.password.get_secret_value() not in shown
    assert caught.value.__context__ is None


async def test_a_page_that_is_too_large_is_refused(app_engine: AsyncEngine) -> None:
    source = Source()

    with pytest.raises(ValueError, match=f"at most {MAX_EVIDENCE}"):
        await read(app_engine, source, *(uuid7() for _ in range(MAX_EVIDENCE + 1)))
    assert source.asked == []


async def test_a_source_that_can_be_asked_never_goes_by_its_label(
    app_engine: AsyncEngine,
) -> None:
    (evidence_id,) = await save(app_engine, evidence())

    with pytest.raises(ValueError, match="asked"):
        await read(
            app_engine, Source(), evidence_id, sources_by_label=frozenset({"assets", "wazuh"})
        )


@pytest.mark.parametrize("state", EvidenceState)
async def test_only_a_state_that_can_be_read_has_a_copy(
    app_engine: AsyncEngine, state: EvidenceState
) -> None:
    (evidence_id,) = await save(app_engine, evidence())
    (found,) = await read(app_engine, Source(), evidence_id)
    readable = {EvidenceState.UNCHANGED, EvidenceState.CHANGED, EvidenceState.NOT_COMPARED}

    wrong = None if state in readable else found.saved
    with pytest.raises(ValidationError, match="copy"):
        CheckedEvidence(evidence_id=evidence_id, state=state, saved=wrong)
