"""Whole investigations on a real Wazuh indexer, compared with the same ones in memory.

Start the indexer as test_wazuh_live_search.py says.
"""

import json
from contextlib import AbstractContextManager, ExitStack
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import pytest
from wazuh_indexer import (
    OWN_TEAM,
    WazuhIndexer,
    keep_odd_alerts,
    load_script,
    open_test_indexer,
)
from wazuh_samples import SAMPLES_FOLDER

from knowledge_platform.agent import investigate
from knowledge_platform.core import (
    CheckStatus,
    DataAge,
    Investigation,
    RecordEvidence,
    RecordQuery,
    SearchResults,
)
from knowledge_platform.packs.wazuh import AlertSearch, Indexer

pytestmark = [pytest.mark.anyio, pytest.mark.wazuh_indexer]

score = load_script(Path(__file__).parents[1] / "deploy/wazuh/test-alerts/score.py")
BUILDING = SAMPLES_FOLDER / "test-alerts" / "building"
CHECKLIST = score.read_checklist(BUILDING)
CASES = {case.name: case for case in score.read_cases(BUILDING)}
ATTACK, HARMLESS = "b05", "b09"
# The search for sign-ins of the source and the check of its address.
EARLY_SEARCHES = 4
# Made here, because it starts an event loop of its own.
IN_MEMORY = {name: score.investigate_case(CASES[name], CHECKLIST) for name in (ATTACK, HARMLESS)}


@pytest.fixture(scope="module")
def wazuh() -> WazuhIndexer:
    indexer = open_test_indexer()
    indexer.wait_until_ready()
    # Every search covers all alerts, and a case must stand alone.
    indexer.remove_all_alerts()
    indexer.reset_pipeline()
    rules = keep_odd_alerts(indexer)
    assert rules.returncode == 0, rules.stderr
    return indexer


def own_alerts(name: str) -> list[dict]:
    """The alerts of a case, from a machine of the group that the limited user may see."""
    return [
        alert | {"agent": alert["agent"] | {"labels": {"team": OWN_TEAM}}}
        for alert in score.read_alerts(BUILDING, name)
    ]


def source_hash(alert: dict) -> bytes:
    return sha256(json.dumps(alert, sort_keys=True).encode()).digest()


async def ask(
    wazuh: WazuhIndexer,
    name: str,
    *,
    checked_at: datetime | None = None,
    data_age: DataAge | None = None,
) -> Investigation:
    case = CASES[name]
    indexer, _ = wazuh.connect("limited", timeout_seconds=5)
    async with indexer:
        return await investigate(
            case.start,
            CHECKLIST,
            AlertSearch(indexer),
            frozenset({score.ACCESS_LABEL}),
            checked_at=checked_at or score.stand_in_age(case).checked_at,
            data_age=data_age,
        )


class BreaksHalfway(AlertSearch):
    """Something happens to the indexer after the first searches of an investigation."""

    def __init__(self, indexer: Indexer, breaks: ExitStack, fault: AbstractContextManager) -> None:
        super().__init__(indexer)
        self._breaks = breaks
        self._fault = fault
        self._left = EARLY_SEARCHES

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
        self._count()
        return await super().search_records(query)

    async def count_records(self, query: RecordQuery) -> int:
        self._count()
        return await super().count_records(query)

    def _count(self) -> None:
        if self._left == 0:
            self._breaks.enter_context(self._fault)
        self._left -= 1


def statuses(found: Investigation) -> dict[str, CheckStatus]:
    return {result.name: result.status for result in found.results}


@pytest.mark.parametrize(("name", "verdict"), [(ATTACK, "real"), (HARMLESS, "noise")])
async def test_an_investigation_gives_the_same_as_in_memory(
    wazuh: WazuhIndexer, name: str, verdict: str
) -> None:
    with wazuh.own_index(*own_alerts(name)):
        live = await ask(wazuh, name, data_age=score.stand_in_age(CASES[name]))

    # A dump leaves out the hashes of the sources, which only the live search knows.
    assert live.model_dump() == IN_MEMORY[name].model_dump()
    found = [item for result in live.results for run in result.searches for item in run.evidence]
    hashes = {alert["id"]: source_hash(alert) for alert in own_alerts(name)}
    assert found
    assert all(item.source_hash == hashes[item.record.ref.source_id] for item in found)
    assert live.verdict == verdict


async def test_the_age_of_the_data_is_measured(wazuh: WazuhIndexer) -> None:
    newest = CASES[HARMLESS].records[-1].occurred_at
    now = datetime.now(UTC)
    with wazuh.own_index(*own_alerts(HARMLESS)):
        found = await ask(wazuh, HARMLESS, checked_at=now)

    assert found.data_age == DataAge(checked_at=now, newest_visible=newest, newest_in_place=newest)
    # The data stops long before now, so what is known up to now is missing.
    assert found.verdict == "needs_a_person"
    assert "all places" in found.warnings[0]


@pytest.mark.parametrize("name", [ATTACK, HARMLESS])
async def test_a_stopped_indexer_gives_failed_checks_and_no_verdict(
    wazuh: WazuhIndexer, name: str
) -> None:
    with wazuh.own_index(*own_alerts(name)):
        with wazuh.stopped():
            found = await ask(wazuh, name)
        wazuh.wait_until_ready()

    searched = [result for result in found.results if result.searches]
    assert searched
    assert {result.status for result in searched} == {CheckStatus.FAILED}
    assert CheckStatus.NOTHING_FOUND not in statuses(found).values()
    assert found.data_age.newest_visible is None
    assert found.verdict == "needs_a_person"


async def test_an_alert_that_cannot_be_read_stops_noise(wazuh: WazuhIndexer) -> None:
    case = CASES[HARMLESS]
    alerts = own_alerts(HARMLESS)
    broken = deepcopy(next(alert for alert in alerts if alert["id"] == case.start.ref.source_id))
    broken["id"] = "1790000000.1"
    del broken["rule"]["description"]
    with wazuh.own_index(*alerts, broken):
        found = await ask(wazuh, HARMLESS, data_age=score.stand_in_age(case))

    (before,) = (result for result in found.results if result.name == "just_before")
    # Besides the broken alert, only the investigated one is there, and that is not a find.
    assert before.status is CheckStatus.FAILED
    assert sum(search.unreadable for search in before.searches) == 1
    assert found.verdict == "needs_a_person"
    assert "The check just_before failed" in found.missing


@pytest.mark.parametrize("fault", ["stopped", "silent"])
async def test_an_indexer_that_breaks_halfway_keeps_what_was_found(
    wazuh: WazuhIndexer, fault: str
) -> None:
    case = CASES[ATTACK]
    age = score.stand_in_age(case)
    with wazuh.own_index(*own_alerts(ATTACK)):
        indexer, _ = wazuh.connect("limited", timeout_seconds=1)
        with ExitStack() as breaks:
            async with indexer:
                found = await investigate(
                    case.start,
                    CHECKLIST,
                    BreaksHalfway(indexer, breaks, getattr(wazuh, fault)()),
                    frozenset({score.ACCESS_LABEL}),
                    checked_at=age.checked_at,
                    data_age=age,
                    time_limit=timedelta(seconds=8),
                )
        wazuh.wait_until_ready()

    early, late = found.results[:3], [item for item in found.results[3:] if item.searches]
    complete = IN_MEMORY[ATTACK].results[:3]
    assert [item.model_dump() for item in early] == [item.model_dump() for item in complete]
    assert late
    assert {item.status for item in late} == {CheckStatus.FAILED}
    assert found.verdict != "noise"
    assert found.missing or found.proofs
