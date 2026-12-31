"""Checks the saved test alerts and their verdicts. No verdict is repeated here."""

import asyncio
import importlib
import json
import sys
import tomllib
from collections import Counter
from pathlib import Path

import pytest
from wazuh_samples import ALERTS, ASSETS, RAW_ALERTS, SAMPLES_FOLDER, SITUATIONS, connect, read_all

from knowledge_platform.core import Record

ROOT = Path(__file__).parents[1]
SCRIPT_FOLDER = ROOT / "deploy" / "wazuh" / "test-alerts"
sys.path.insert(0, str(SCRIPT_FOLDER))
try:
    reader = importlib.import_module("read_cases")
    planner = importlib.import_module("plan_steps")
finally:
    sys.path.remove(str(SCRIPT_FOLDER))

FOLDER = SAMPLES_FOLDER / "test-alerts"
PARTS = ("building", "kept-aside")
SIZES = {"building": 16, "kept-aside": 30}
VERDICTS = {"real", "noise", "needs a person"}
MIN_KEPT_ASIDE_PER_VERDICT = 8


def read_file(part: str) -> dict:
    return tomllib.loads((FOLDER / part / "cases.toml").read_text(encoding="utf-8"))


def read_index(part: str) -> dict[str, dict]:
    return json.loads((FOLDER / part / "index.json").read_text(encoding="utf-8"))


def read_evidence(part: str) -> dict[str, dict[str, list[str]]]:
    return json.loads((FOLDER / part / "evidence.json").read_text(encoding="utf-8"))


def read_case_alerts(part: str) -> dict[str, list[dict]]:
    return {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((FOLDER / part / "alerts").glob("*.json"))
    }


def map_part(part: str) -> list[Record]:
    connector = connect(
        alerts_instance="test-alerts",
        alerts_folder=str(FOLDER / part / "alerts"),
        assets_file=str(FOLDER / "assets.csv"),
    )["wazuh"]
    items, _, _ = asyncio.run(read_all(connector))
    return [ALERTS.map(item) for item in items]


CASES = {part: read_file(part)["case"] for part in PARTS}
CASE_ALERTS = {part: read_case_alerts(part) for part in PARTS}
RECORDS = {part: map_part(part) for part in PARTS}
ALL_CASES = [(part, case) for part in PARTS for case in CASES[part]]
CASE_IDS = [case["id"] for _, case in ALL_CASES]


@pytest.mark.parametrize("part", PARTS)
def test_the_part_has_its_size_and_every_kind(part: str) -> None:
    assert len(CASES[part]) == SIZES[part]
    assert {case["kind"] for case in CASES[part]} == set(SITUATIONS)
    assert set(CASE_ALERTS[part]) == set(read_index(part)) == {case["id"] for case in CASES[part]}


def test_each_verdict_is_kept_aside_often_enough() -> None:
    counts = Counter(case["verdict"] for case in CASES["kept-aside"])

    assert set(counts) == VERDICTS
    assert min(counts.values()) >= MIN_KEPT_ASIDE_PER_VERDICT


@pytest.mark.parametrize("kind", SITUATIONS)
def test_each_kind_has_a_harmless_and_a_harmful_case(kind: str) -> None:
    assert {"real", "noise"} <= {case["verdict"] for _, case in ALL_CASES if case["kind"] == kind}


@pytest.mark.parametrize("part", PARTS)
def test_the_file_says_by_role_who_checked_the_verdicts(part: str) -> None:
    assert read_file(part)["checked_by"] == "project owner"


@pytest.mark.parametrize("part", PARTS)
def test_the_pack_reads_every_alert(part: str) -> None:
    alerts = [alert for case in CASE_ALERTS[part].values() for alert in case]

    assert len(RECORDS[part]) == len(alerts)
    assert all(record.fields.get("activity") for record in RECORDS[part])


def test_the_pack_reads_the_asset_list_with_every_account_that_exists() -> None:
    connector = connect(assets_file=str(FOLDER / "assets.csv"))["assets"]
    items, _, _ = asyncio.run(read_all(connector))
    names = {ASSETS.map(item).title for item in items}
    signed_in = {
        event["account"]
        for _, case in ALL_CASES
        for event in case["events"]
        if event["do"] in {"sign-in", "command"}
    }

    assert signed_in | {case["machine"] for _, case in ALL_CASES} <= names


def test_no_alert_is_used_twice_or_is_one_of_the_older_samples() -> None:
    ids = [a["id"] for part in PARTS for case in CASE_ALERTS[part].values() for a in case]

    assert len(ids) == len(set(ids))
    assert not set(ids) & {alert["id"] for alert in RAW_ALERTS}


@pytest.mark.parametrize(("part", "case"), ALL_CASES, ids=CASE_IDS)
def test_the_evidence_of_the_case_is_in_its_alerts(part: str, case: dict) -> None:
    entry = read_index(part)[case["id"]]
    evidence = read_evidence(part)[case["id"]]
    ids = {alert["id"] for alert in CASE_ALERTS[part][case["id"]]}
    labels = {label for item in case["must_find"] for label in item["labels"]}

    assert case["verdict"] in VERDICTS
    assert case["reason"]
    assert entry["kind"] == case["kind"]
    assert entry["start_alert_id"] in ids & set(evidence[case["start"]])
    assert labels <= set(evidence)
    assert all(found and set(found) <= ids for found in evidence.values())


@pytest.mark.parametrize("case", reader.read_cases(FOLDER), ids=lambda case: case.id)
def test_the_saved_alerts_belong_to_the_case_as_it_is_written_now(case: object) -> None:
    """After a change of the events, the alerts must be made again."""
    steps = [
        step
        for plan in planner.plan_case(case)
        for segment in plan.segments
        for _, step in segment
    ]
    lines = {step.text for step in steps if step.how == "log"}
    paths = {step.path for step in steps if step.how != "log"}
    alerts = CASE_ALERTS[case.part][case.id]
    start_id = read_index(case.part)[case.id]["start_alert_id"]
    (start,) = [alert for alert in alerts if alert["id"] == start_id]

    assert {a["full_log"] for a in alerts if "syscheck" not in a} <= lines
    assert {a["syscheck"]["path"] for a in alerts if "syscheck" in a} == paths
    assert case.start_rule in {None, start["rule"]["id"]}


@pytest.mark.parametrize("part", PARTS)
def test_the_index_gives_no_answer_away(part: str) -> None:
    assert {key for entry in read_index(part).values() for key in entry} == {
        "kind",
        "start_alert_id",
    }


def test_a_search_for_software_finds_alerts_in_both_parts() -> None:
    for part in PARTS:
        assert any(r.fields.get("activity") == "software_changed" for r in RECORDS[part])


def test_no_code_or_runbook_uses_the_part_that_is_kept_aside() -> None:
    folders = (ROOT / "src", SAMPLES_FOLDER / "runbooks")
    files = [path for folder in folders for path in folder.rglob("*") if path.is_file()]
    readable = [path for path in files if path.suffix != ".pyc"]

    assert readable
    assert [path for path in readable if b"kept-aside" in path.read_bytes()] == []
