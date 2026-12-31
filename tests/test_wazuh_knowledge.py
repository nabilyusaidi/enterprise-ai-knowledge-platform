"""Checks that the runbooks and the asset list cover the saved Wazuh alerts."""

import csv
import ipaddress
import json
import re
from pathlib import Path

import pytest

SAMPLES_FOLDER = Path(__file__).parents[1] / "samples" / "wazuh"
RUNBOOKS = sorted((SAMPLES_FOLDER / "runbooks").glob("*.md"))
ALERTS = [
    alert
    for path in sorted((SAMPLES_FOLDER / "alerts").glob("*.json"))
    for alert in json.loads(path.read_text(encoding="utf-8"))
]


def read_assets() -> list[dict[str, str]]:
    with (SAMPLES_FOLDER / "assets.csv").open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file, strict=True))


ASSETS = read_assets()


def names_of(asset_type: str) -> set[str]:
    return {asset["name"] for asset in ASSETS if asset["type"] == asset_type}


def rules_of(runbook: Path) -> list[str]:
    line = re.search(r"^\*\*Rules:\*\* (.+)$", runbook.read_text(encoding="utf-8"), re.MULTILINE)
    assert line is not None, f"{runbook.name} has no line with its rules"
    return line[1].split(", ")


def test_every_alert_type_has_a_runbook() -> None:
    covered = {rule for runbook in RUNBOOKS for rule in rules_of(runbook)}

    assert {alert["rule"]["id"] for alert in ALERTS} <= covered


@pytest.mark.parametrize("runbook", RUNBOOKS, ids=lambda path: path.stem)
def test_runbook_says_what_to_check_how_to_decide_and_what_to_do(runbook: Path) -> None:
    text = runbook.read_text(encoding="utf-8")

    assert text.startswith("# ")
    assert re.findall(r"^## (.+)$", text, re.MULTILINE) == ["Check", "Decide", "Do"]


@pytest.mark.parametrize("runbook", RUNBOOKS, ids=lambda path: path.stem)
def test_runbook_links_lead_to_other_runbooks(runbook: Path) -> None:
    links = re.findall(r"\]\(([^)]+)\)", runbook.read_text(encoding="utf-8"))

    assert set(links) <= {path.name for path in RUNBOOKS} - {runbook.name}


@pytest.mark.parametrize("runbook", RUNBOOKS, ids=lambda path: path.stem)
def test_runbook_steps_name_both_rules_for_administrator_commands(runbook: Path) -> None:
    # Wazuh gives 5403 to the first such command of an account, and 5402 to every later one.
    one_rule_only = [
        line
        for line in runbook.read_text(encoding="utf-8").splitlines()
        if ("5402" in line) != ("5403" in line)
    ]

    assert one_rule_only == []


@pytest.mark.parametrize("runbook", RUNBOOKS, ids=lambda path: path.stem)
def test_runbook_steps_about_software_name_their_rules(runbook: Path) -> None:
    check = runbook.read_text(encoding="utf-8").split("## Check")[1].split("## Decide")[0]
    unnamed = [
        line
        for line in check.splitlines()
        if re.search(r"software (installed|update)", line)
        # A removal gives 2902 as well, so 2902 alone does not show an installation.
        if not ("2902" in line and "2903" in line)
    ]

    assert unnamed == []


def test_readme_lists_the_rules_of_every_runbook() -> None:
    readme = (SAMPLES_FOLDER / "README.md").read_text(encoding="utf-8")

    listed = dict(re.findall(r"^\| `([\w-]+\.md)` \| ([\d, ]+) \|$", readme, re.MULTILINE))

    assert listed == {runbook.name: ", ".join(rules_of(runbook)) for runbook in RUNBOOKS}


def test_every_question_names_a_runbook_and_every_runbook_has_a_question() -> None:
    questions = json.loads((SAMPLES_FOLDER / "questions.json").read_text(encoding="utf-8"))

    assert {item["runbook"] for item in questions} == {path.name for path in RUNBOOKS}
    assert len({item["question"] for item in questions}) == len(questions)


def test_every_machine_is_in_the_asset_list() -> None:
    machines = {alert[role]["name"] for alert in ALERTS for role in ("agent", "manager")}

    assert machines == names_of("machine")


def test_every_account_is_in_the_asset_list() -> None:
    accounts = {
        alert["data"][field]
        for alert in ALERTS
        for field in ("srcuser", "dstuser")
        if field in alert.get("data", {})
    }

    assert accounts == names_of("account")


def test_machine_addresses_match_the_alerts() -> None:
    in_alerts = {
        alert["agent"]["name"]: alert["agent"]["ip"] for alert in ALERTS if "ip" in alert["agent"]
    }
    in_list = {asset["name"]: asset["address"] for asset in ASSETS if asset["address"]}

    assert in_list == in_alerts
    assert all(ipaddress.ip_address(address) for address in in_list.values())


def test_assets_are_complete_and_listed_once() -> None:
    keys = [(asset["type"], asset["name"]) for asset in ASSETS]

    assert len(keys) == len(set(keys))
    assert {asset["type"] for asset in ASSETS} == {"machine", "account"}
    assert {asset["importance"] for asset in ASSETS} <= {"high", "medium", "low"}
    assert all(asset["description"] for asset in ASSETS)
