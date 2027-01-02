"""Checks the saved test alerts and their verdicts. No verdict is repeated here."""

import asyncio
import importlib
import json
import logging
import os
import shutil
import subprocess
import sys
import tomllib
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from wazuh_samples import (
    ALERTS,
    ASSETS,
    RAW_ALERTS,
    SAMPLES_FOLDER,
    SITUATIONS,
    connect,
    map_alert,
    read_all,
)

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
PARTS = ("building", "kept-aside", "kept-aside-2")
SIZES = {"building": 16, "kept-aside": 30, "kept-aside-2": 30}
# Nobody who writes rules may see these cases before they are scored.
CLOSED = "kept-aside-2"
NOT_CHECKED = "not checked yet"
VERDICTS = {"real", "noise", "needs a person"}
MIN_KEPT_ASIDE_PER_VERDICT = 8


@contextmanager
def name_only(part: str, case_id: str | None = None) -> Iterator[None]:
    """A failure in the closed part names the case, because people who write rules read it."""
    if part != CLOSED:
        yield
        return
    previous = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        yield
    except Exception:  # noqa: BLE001 - any error text could show what the case tells
        text = f"something is wrong with {f'case {case_id} in ' if case_id else ''}{part}"
        # "from None" and no trace: pytest would print the first error as well.
        raise pytest.fail.Exception(text, pytrace=False) from None
    finally:
        logging.disable(previous)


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


def read_part(part: str) -> tuple[list[dict], dict[str, list[dict]]]:
    """The written cases, and the alerts of each."""
    with name_only(part):
        return read_file(part)["case"], read_case_alerts(part)


def map_part(part: str) -> list[Record]:
    connector = connect(
        alerts_instance="test-alerts",
        alerts_folder=str(FOLDER / part / "alerts"),
        assets_file=str(FOLDER / "assets.csv"),
    )["wazuh"]
    items, _, _ = asyncio.run(read_all(connector))
    return [ALERTS.map(item) for item in items]


_READ = {part: read_part(part) for part in PARTS}
CASES = {part: cases for part, (cases, _) in _READ.items()}
CASE_ALERTS = {part: alerts for part, (_, alerts) in _READ.items()}
RECORDS = {part: map_part(part) for part in PARTS if part != CLOSED}
ALL_CASES = [(part, case) for part in PARTS for case in CASES[part]]
CASE_IDS = [case["id"] for _, case in ALL_CASES]
MACHINES = reader.read_machines(FOLDER / "assets.csv")


@pytest.mark.parametrize("part", PARTS)
def test_the_part_has_its_size_and_every_kind(part: str) -> None:
    with name_only(part):
        assert len(CASES[part]) == SIZES[part]
        assert {case["kind"] for case in CASES[part]} == set(SITUATIONS)
        ids = {case["id"] for case in CASES[part]}
        assert set(CASE_ALERTS[part]) == set(read_index(part)) == ids


@pytest.mark.parametrize("part", ["kept-aside", CLOSED])
def test_each_verdict_is_kept_aside_often_enough(part: str) -> None:
    with name_only(part):
        counts = Counter(case["verdict"] for case in CASES[part])

        assert set(counts) == VERDICTS
        assert min(counts.values()) >= MIN_KEPT_ASIDE_PER_VERDICT


@pytest.mark.parametrize("kind", SITUATIONS)
def test_each_kind_has_a_harmless_and_a_harmful_case(kind: str) -> None:
    older = [case for part, case in ALL_CASES if part != CLOSED]

    assert {"real", "noise"} <= {case["verdict"] for case in older if case["kind"] == kind}


@pytest.mark.parametrize("kind", SITUATIONS)
def test_each_kind_of_the_closed_part_has_a_harmless_and_a_harmful_case(kind: str) -> None:
    with name_only(CLOSED):
        found = {case["verdict"] for case in CASES[CLOSED] if case["kind"] == kind}
        assert {"real", "noise"} <= found


@pytest.mark.parametrize("part", PARTS)
def test_the_file_says_by_role_who_checked_the_verdicts(part: str) -> None:
    accepted = {"project owner", NOT_CHECKED} if part == CLOSED else {"project owner"}

    with name_only(part):
        assert read_file(part)["checked_by"] in accepted


def test_a_failure_in_the_closed_part_names_only_the_case(tmp_path: Path) -> None:
    """Runs pytest itself, with the settings that print the most."""
    test = tmp_path / "test_example.py"
    test.write_text(
        "from test_wazuh_test_alerts import CLOSED, name_only\n\n"
        "def test_example():\n"
        "    with name_only(CLOSED, 'x01'):\n"
        "        story = ''.join(['the', 'story'])\n"
        "        assert story == 'other'\n",
        encoding="utf-8",
    )
    result = subprocess.run(  # noqa: S603 - fixed arguments
        [
            *(sys.executable, "-m", "pytest", "-vv", "--tb=long", "--showlocals"),
            *("-p", "no:cacheprovider", "--rootdir", str(tmp_path), str(test)),
        ],
        env={"PATH": os.environ["PATH"], "PYTHONPATH": str(Path(__file__).parent)},
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 1
    assert f"something is wrong with case x01 in {CLOSED}" in result.stdout
    assert "thestory" not in result.stdout + result.stderr


def add_a_key_to_the_index(closed: Path) -> None:
    index = json.loads((closed / "index.json").read_text(encoding="utf-8"))
    changed = {name: entry | {entry["start_alert_id"]: 1} for name, entry in index.items()}
    (closed / "index.json").write_text(json.dumps(changed), encoding="utf-8")


def repeat_an_alert(closed: Path) -> None:
    first, second = sorted((closed / "alerts").iterdir())[:2]
    alerts = [json.loads(path.read_text(encoding="utf-8")) for path in (first, second)]
    second.write_text(json.dumps([*alerts[1], alerts[0][0]]), encoding="utf-8")


def remove_a_case(closed: Path) -> None:
    text = (closed / "cases.toml").read_text(encoding="utf-8")
    (closed / "cases.toml").write_text(text[: text.rindex("[[case]]")], encoding="utf-8")


def remove_a_value(closed: Path) -> None:
    text = (closed / "cases.toml").read_text(encoding="utf-8")
    (closed / "cases.toml").write_text(
        text.replace("account = ", "acount = ", 1), encoding="utf-8"
    )


def break_the_cases(closed: Path) -> None:
    with (closed / "cases.toml").open("a", encoding="utf-8") as file:
        file.write("x = = 1\n")


def break_an_alert(closed: Path) -> None:
    path = min((closed / "alerts").iterdir())
    path.write_text(path.read_text(encoding="utf-8")[:-9], encoding="utf-8")


def copy_project(folder: Path) -> Path:
    """Copies what this file reads. Returns the closed part, which may then be damaged."""
    shutil.copytree(SAMPLES_FOLDER, folder / "samples" / "wazuh")
    for name in ("deploy", "src"):
        (folder / name).symlink_to(ROOT / name)
    (folder / "tests").mkdir()
    for name in ("test_wazuh_test_alerts.py", "wazuh_samples.py"):
        shutil.copy(ROOT / "tests" / name, folder / "tests" / name)
    return folder / "samples" / "wazuh" / "test-alerts" / CLOSED


def closed_texts() -> set[str]:
    """What nobody may see: ids, times, commands, addresses and everything that was written."""
    alerts = [alert for case in CASE_ALERTS[CLOSED].values() for alert in case]
    written = [
        text
        for case in CASES[CLOSED]
        for text in (
            case["reason"],
            *case.get("nothing_found", []),
            *case.get("misleading", []),
            *(item["fact"] for item in case["must_find"]),
            *(event.get("command", "") for event in case["events"]),
            *(event.get("from", "") for event in case["events"]),
        )
    ]
    found = [alert[name] for alert in alerts for name in ("id", "timestamp", "full_log")]
    return {text for text in (*written, *found) if text}


@pytest.mark.parametrize(
    ("damage", "failing"),
    [
        (add_a_key_to_the_index, "test_the_index_gives_no_answer_away[kept-aside-2]"),
        (repeat_an_alert, "test_no_alert_is_used_twice_or_is_one_of_the_older_samples"),
        (remove_a_case, "test_the_part_has_its_size_and_every_kind[kept-aside-2]"),
        (remove_a_value, "test_the_pack_reads_the_asset_list"),
        (break_the_cases, None),
        (break_an_alert, None),
    ],
)
def test_no_failure_of_this_file_shows_a_closed_case(
    tmp_path: Path, damage: Callable[[Path], None], failing: str | None
) -> None:
    """Runs this file on a damaged copy, so a new test that fails on it is checked too."""
    with name_only(CLOSED):
        damage(copy_project(tmp_path))
        result = subprocess.run(  # noqa: S603 - fixed arguments
            [
                *(sys.executable, "-m", "pytest", "-vv", "--tb=long", "--showlocals"),
                *("-p", "no:cacheprovider", "--rootdir", str(tmp_path)),
                *("-k", "not shows_a_closed_case and not names_only_the_case"),
                str(tmp_path / "tests" / "test_wazuh_test_alerts.py"),
            ],
            env={"PATH": os.environ["PATH"], "PYTHONPATH": str(tmp_path / "tests")},
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        output = result.stdout + result.stderr
        leaks = sum(text in output for text in closed_texts()) + output.count("'kind': ")

        ended = "FAILED" if failing else "ERROR"
        is_found = any(
            line.startswith(ended) and (failing or "") in line for line in output.splitlines()
        )
        is_guarded = "something is wrong with" in output

    # Only a number and two answers stay here, because this test must not show a case either.
    del output, result
    assert leaks == 0
    assert is_found
    assert is_guarded


def test_a_failure_in_another_part_shows_the_problem() -> None:
    with pytest.raises(ValueError, match="the problem"), name_only("building", "x01"):
        raise ValueError("the problem")


def test_the_scripts_read_every_part() -> None:
    with name_only(CLOSED):
        assert Counter(case.part for case in reader.read_cases(FOLDER)) == SIZES


@pytest.mark.parametrize("case_id", [case["id"] for case in CASES[CLOSED]])
def test_the_pack_reads_every_alert_of_the_closed_part(case_id: str) -> None:
    with name_only(CLOSED, case_id):
        alerts = CASE_ALERTS[CLOSED][case_id]
        records = [map_alert(alert) for alert in alerts]

        assert records
        assert all(record.fields.get("activity") for record in records)


def test_the_connector_reads_the_whole_closed_part() -> None:
    with name_only(CLOSED):
        assert len(map_part(CLOSED)) == sum(len(alerts) for alerts in CASE_ALERTS[CLOSED].values())


@pytest.mark.parametrize("part", RECORDS)
def test_the_pack_reads_every_alert(part: str) -> None:
    alerts = [alert for case in CASE_ALERTS[part].values() for alert in case]

    assert len(RECORDS[part]) == len(alerts)
    assert all(record.fields.get("activity") for record in RECORDS[part])


def test_the_pack_reads_the_asset_list_with_every_account_that_exists() -> None:
    connector = connect(assets_file=str(FOLDER / "assets.csv"))["assets"]
    items, _, _ = asyncio.run(read_all(connector))
    names = {ASSETS.map(item).title for item in items}
    for part, case in ALL_CASES:
        with name_only(part, case["id"]):
            signed_in = {
                event["account"]
                for event in case["events"]
                if event["do"] in {"sign-in", "command"}
            }
            assert signed_in | {case["machine"]} <= names


def test_no_alert_is_used_twice_or_is_one_of_the_older_samples() -> None:
    used = {alert["id"] for alert in RAW_ALERTS}
    # The closed part is the last one, so it is never in `used` while another part is checked.
    for part in PARTS:
        with name_only(part):
            ids = [alert["id"] for case in CASE_ALERTS[part].values() for alert in case]
            assert len(ids) == len(set(ids))
            assert used.isdisjoint(ids)
            used |= set(ids)


@pytest.mark.parametrize(("part", "case"), ALL_CASES, ids=CASE_IDS)
def test_the_evidence_of_the_case_is_in_its_alerts(part: str, case: dict) -> None:
    with name_only(part, case["id"]):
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


@pytest.mark.parametrize(("part", "case"), ALL_CASES, ids=CASE_IDS)
def test_the_saved_alerts_belong_to_the_case_as_it_is_written_now(part: str, case: dict) -> None:
    """After a change of the events, the alerts must be made again."""
    with name_only(part, case["id"]):
        written = reader.read_case(case, part, MACHINES)
        steps = [
            step
            for plan in planner.plan_case(written)
            for segment in plan.segments
            for _, step in segment
        ]
        lines = {step.text for step in steps if step.how == "log"}
        paths = {step.path for step in steps if step.how != "log"}
        alerts = CASE_ALERTS[part][written.id]
        start_id = read_index(part)[written.id]["start_alert_id"]
        (start,) = [alert for alert in alerts if alert["id"] == start_id]

        assert {a["full_log"] for a in alerts if "syscheck" not in a} <= lines
        assert {a["syscheck"]["path"] for a in alerts if "syscheck" in a} == paths
        assert written.start_rule in {None, start["rule"]["id"]}


@pytest.mark.parametrize("part", PARTS)
def test_the_index_gives_no_answer_away(part: str) -> None:
    with name_only(part):
        keys = {key for entry in read_index(part).values() for key in entry}
        assert keys == {"kind", "start_alert_id"}


@pytest.mark.parametrize("part", PARTS)
def test_a_search_for_software_finds_alerts_in_every_part(part: str) -> None:
    with name_only(part):
        assert any(r.fields.get("activity") == "software_changed" for r in map_part(part))


def test_no_code_or_runbook_uses_a_part_that_is_kept_aside() -> None:
    folders = (ROOT / "src", SAMPLES_FOLDER / "runbooks")
    files = [path for folder in folders for path in folder.rglob("*") if path.is_file()]
    readable = [path for path in files if path.suffix != ".pyc"]

    assert readable
    assert [path for path in readable if b"kept-aside" in path.read_bytes()] == []
