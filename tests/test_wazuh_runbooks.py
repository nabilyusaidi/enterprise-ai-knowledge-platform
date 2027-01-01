"""Checks which runbooks belong to a rule number."""

import json
import shutil
from pathlib import Path

import pytest
from wazuh_samples import RUNBOOK_DOCUMENTS, SAMPLES_FOLDER

from knowledge_platform.core import ConnectorError
from knowledge_platform.packs.wazuh.runbooks import RunbooksByRule, read_runbooks_by_rule

FOLDER = SAMPLES_FOLDER / "runbooks"
BUILDING_ALERTS = SAMPLES_FOLDER / "test-alerts" / "building" / "alerts"
NONE: tuple[str, ...] = ()

# Every rule in the building cases. The project owner checks this table.
EXPECTED = {
    "550": ("changed-file.md",),
    "553": ("changed-file.md",),
    "554": ("changed-file.md", "new-service.md"),
    "2901": NONE,
    "2902": NONE,
    "2904": NONE,
    "5402": ("administrator-command.md",),
    "5501": ("successful-login.md",),
    "5502": ("successful-login.md",),
    "5503": ("failed-logins-real-account.md", "failed-logins-unknown-account.md"),
    "5551": ("failed-logins-real-account.md", "failed-logins-unknown-account.md"),
    "5710": ("failed-logins-unknown-account.md",),
    "5712": ("failed-logins-unknown-account.md",),
    "5715": ("successful-login.md",),
    "5760": ("failed-logins-real-account.md",),
    "5763": ("failed-logins-real-account.md",),
    "5901": ("new-account.md",),
    "5902": ("new-account.md",),
    "40112": ("login-after-failures.md",),
}


def names_for(runbooks: RunbooksByRule, rule: str) -> tuple[str, ...]:
    return tuple(runbook.file_name for runbook in runbooks.find(rule))


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    return Path(shutil.copytree(FOLDER, tmp_path / "runbooks"))


def replace_list(folder: Path, line: str) -> None:
    path = folder / "new-service.md"
    text = path.read_text(encoding="utf-8")
    assert "**Rules:** 554\n" in text
    path.write_text(text.replace("**Rules:** 554\n", f"{line}\n"), encoding="utf-8")


def test_the_table_has_every_rule_of_the_building_cases() -> None:
    used = {
        alert["rule"]["id"]
        for path in BUILDING_ALERTS.glob("*.json")
        for alert in json.loads(path.read_text(encoding="utf-8"))
    }

    assert used == set(EXPECTED)


@pytest.mark.parametrize(("rule", "names"), EXPECTED.items(), ids=EXPECTED)
def test_each_rule_has_its_runbooks_or_none(rule: str, names: tuple[str, ...]) -> None:
    assert names_for(read_runbooks_by_rule(FOLDER), rule) == names


def test_a_runbook_has_what_a_report_needs() -> None:
    (runbook,) = read_runbooks_by_rule(FOLDER).find("40112")

    assert runbook.title == "Sign-in after many failures"
    assert runbook.rules == ("40112",)
    assert runbook.text == (FOLDER / "login-after-failures.md").read_text(encoding="utf-8")


def test_the_order_does_not_depend_on_the_order_of_the_runbooks() -> None:
    both = read_runbooks_by_rule(FOLDER).find("554")

    assert RunbooksByRule(reversed(both)).find("554") == both


def test_the_stored_documents_have_the_same_rules() -> None:
    runbooks = read_runbooks_by_rule(FOLDER)
    stored = {(d.ref.source_id, rule) for d in RUNBOOK_DOCUMENTS for rule in d.metadata["rules"]}

    assert stored == {(name, rule) for _, rule in stored for name in names_for(runbooks, rule)}


@pytest.mark.parametrize(
    "line",
    [
        "**Rules:** 0554",
        "**Rules:** 1000000",
        "**Rules:** 0",
        "**Rules:** -554",
        "**Rules:** 55x",
        "**Rules:** rule 554",
        "**Rules:** \u0665\u0665\u0664",
        "**Rules:** 550,554",
        "**Rules:** 550 554",
        "**Rules:** 550, 554,",
        "**Rules:** 550-554",
        "**Rules:** 554.",
        "**Rules:** 554 ",
        "**Rules:**  554",
        "**Rules:**554",
        "**Rules:** ",
        "**Rules:**",
    ],
)
def test_a_rule_in_a_wrong_form_is_refused(folder: Path, line: str) -> None:
    replace_list(folder, line)

    with pytest.raises(ConnectorError, match=r"^'new-service\.md': number \d in the list"):
        read_runbooks_by_rule(folder)


def test_the_error_says_which_number_is_wrong(folder: Path) -> None:
    replace_list(folder, "**Rules:** 550, 55x")

    with pytest.raises(ConnectorError, match="number 2 in the list"):
        read_runbooks_by_rule(folder)


def test_the_same_rule_twice_is_refused(folder: Path) -> None:
    replace_list(folder, "**Rules:** 554, 554")

    with pytest.raises(ConnectorError, match=r"^'new-service\.md': .* same rule twice"):
        read_runbooks_by_rule(folder)


@pytest.mark.parametrize(
    "lines",
    [
        "",
        "Rules: 554",
        "**Rules**: 554",
        "- **Rules:** 554",
        "**Rules:** 554\n\n**Rules:** 550",
        "**Rules:** 554\n\n **rules:** 550",
        "**Rules:** 550,\n554",
        "**Rules:** 550\n553, 554",
    ],
)
def test_a_runbook_has_exactly_one_list_on_one_line(folder: Path, lines: str) -> None:
    replace_list(folder, lines)

    with pytest.raises(ConnectorError, match=r"^'new-service\.md': must have exactly one list"):
        read_runbooks_by_rule(folder)


def test_a_rule_that_is_only_named_in_the_text_does_not_count(folder: Path) -> None:
    replace_list(folder, "**Rules:** 554\n\nAnother runbook has **Rules:** 550 in its list.")

    assert names_for(read_runbooks_by_rule(folder), "550") == ("changed-file.md",)


@pytest.mark.parametrize("start", ["", "Draft\n\n# New service\n\n"])
def test_a_runbook_starts_with_its_title(folder: Path, start: str) -> None:
    (folder / "new-service.md").write_text(f"{start}**Rules:** 554\n", encoding="utf-8")

    with pytest.raises(ConnectorError, match=r"^'new-service\.md': must start with a title"):
        read_runbooks_by_rule(folder)


def test_a_file_that_cannot_be_read_is_an_error_and_not_none(folder: Path) -> None:
    (folder / "new-service.md").write_bytes(b"\xff\xfe")

    with pytest.raises(ConnectorError, match=r"^'new-service\.md': is not UTF-8 text$"):
        read_runbooks_by_rule(folder)


def test_a_missing_folder_is_an_error_and_not_none(tmp_path: Path) -> None:
    with pytest.raises(ConnectorError, match="cannot be read"):
        read_runbooks_by_rule(tmp_path / "missing")


@pytest.mark.parametrize("rule", ["", "0554", " 554", "554\n", "0", "1000000", "rule 554"])
def test_a_text_that_is_not_a_rule_number_is_an_error_and_not_none(rule: str) -> None:
    with pytest.raises(ValueError, match="from 1 to 999999"):
        read_runbooks_by_rule(FOLDER).find(rule)
