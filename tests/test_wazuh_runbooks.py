"""Checks which runbooks belong to a rule number, and that the result of a case ends with them."""

import json
import logging
import os
import shutil
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
from attached_errors import text_of_error_and_attached
from pydantic import AnyHttpUrl
from wazuh_indexer import load_script
from wazuh_samples import RUNBOOK_DOCUMENTS, SAMPLES_FOLDER

from knowledge_platform.agent import Claim, Explanation, remove_unsupported_claims
from knowledge_platform.core import (
    Checklist,
    Citation,
    Conclusion,
    ConnectorError,
    Investigation,
)
from knowledge_platform.packs.wazuh import alert_checklist, read_surroundings
from knowledge_platform.packs.wazuh.runbook_settings import RunbookSettings
from knowledge_platform.packs.wazuh.runbooks import (
    RunbooksByRule,
    _link,
    read_runbooks_by_rule,
)

FOLDER = SAMPLES_FOLDER / "runbooks"
BUILDING = SAMPLES_FOLDER / "test-alerts" / "building"
BUILDING_ALERTS = BUILDING / "alerts"
score = load_script(Path(__file__).parents[1] / "deploy/wazuh/test-alerts/score.py")
CASES = {case.name: case for case in score.read_cases(BUILDING)}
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


def checklist_with(
    runbooks_folder: Path | None, runbook_settings: RunbookSettings | None = None
) -> Checklist:
    place = BUILDING.parent
    surroundings = read_surroundings(place / "assets.csv", place / "surroundings.toml")
    return alert_checklist(
        surroundings, runbooks_folder=runbooks_folder, runbook_settings=runbook_settings
    )


def investigate(
    name: str, runbooks_folder: Path | None = FOLDER, *, start_rule: str | None = None
) -> Investigation:
    """Investigate a building case, from its own start or from its first alert of `start_rule`."""
    case = CASES[name]
    if start_rule is not None:
        start = next(item for item in case.records if item.fields["rule_id"] == start_rule)
        case = case._replace(start=start)
    return score.investigate_case(case, checklist_with(runbooks_folder))


def without_conclusion(result: Investigation) -> Investigation:
    return result.model_copy(update={"conclusion": None})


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


# The steps of a runbook


def test_the_steps_are_the_whole_file_without_its_title_and_its_list() -> None:
    for path in FOLDER.glob("*.md"):
        title, rules, steps = path.read_text(encoding="utf-8").split("\n\n", 2)
        runbook = next(
            item
            for item in read_runbooks_by_rule(FOLDER).find(rules.split()[1].rstrip(","))
            if item.file_name == path.name
        )

        assert runbook.guide.name == title.removeprefix("# ")
        assert runbook.guide.steps == steps.strip()
        assert runbook.guide.file_name == path.name


def test_steps_before_the_list_are_kept(folder: Path) -> None:
    (folder / "new-service.md").write_text(
        "# New service\n\nFirst.\n\n**Rules:** 2902\n\nSecond.\n", encoding="utf-8"
    )

    (runbook,) = read_runbooks_by_rule(folder).find("2902")

    assert runbook.guide.steps == "First.\n\nSecond."


def test_steps_that_start_with_a_block_of_commands_keep_its_spaces(folder: Path) -> None:
    replace_list(folder, "**Rules:** 2902\n\n    ls -l\n    id")

    (runbook,) = read_runbooks_by_rule(folder).find("2902")

    assert runbook.guide.steps.startswith("    ls -l\n    id\n")


@pytest.mark.parametrize(
    ("text", "wrong"),
    [
        ("# New service\n\n**Rules:** 554\n", "steps"),
        ("#  \n\n**Rules:** 554\n\nRead the file.\n", "name"),
        ("# New service\n\n**Rules:** 554\n\nsecret-value \x00\n", "steps"),
    ],
    ids=["no steps", "blank title", "NUL character"],
)
def test_a_runbook_that_cannot_be_shown_is_refused(folder: Path, text: str, wrong: str) -> None:
    (folder / "new-service.md").write_text(text, encoding="utf-8")

    with pytest.raises(ConnectorError, match=rf"^'new-service\.md': .*wrong: {wrong}\)") as caught:
        read_runbooks_by_rule(folder)
    assert "secret-value" not in text_of_error_and_attached(caught.value)


# The conclusion of an investigation


@pytest.mark.parametrize("name", CASES)
def test_every_building_case_ends_with_the_runbooks_of_its_rule(name: str) -> None:
    result = investigate(name)
    rule = CASES[name].start.fields["rule_id"]

    assert result.conclusion is not None
    assert result.conclusion.problem is None
    assert tuple(guide.file_name for guide in result.conclusion.guides) == EXPECTED[rule]
    assert f"rule {rule}." in str(result.conclusion.text)
    assert "advice" in str(result.conclusion.text)


@pytest.mark.parametrize("name", CASES)
def test_the_runbooks_change_nothing_else_about_a_building_case(name: str) -> None:
    plain = investigate(name, None)

    assert plain.conclusion is None
    assert without_conclusion(investigate(name)) == plain


def test_a_runbook_supports_no_claim() -> None:
    result = investigate("b06")
    source = (Citation(ref=result.record.ref),)
    supported = Claim(text="The alert has rule '554'.", citations=source)
    from_runbook = Claim(text="Look for a file with '.timer'.", citations=source)
    explanation = Explanation(claims=(supported, from_runbook))

    checked = remove_unsupported_claims(explanation, result)

    assert ".timer" in result.conclusion.guides[1].steps
    assert checked.claims == (supported,)
    assert checked == remove_unsupported_claims(explanation, without_conclusion(result))


def test_an_alert_without_a_runbook_says_so_and_suggests_none() -> None:
    # No building case starts with such an alert, so this one starts with another alert of a case.
    result = investigate("b14", start_rule="2902")

    assert result.conclusion == Conclusion(text="No runbook lists rule 2902.")
    assert without_conclusion(result) == investigate("b14", None, start_rule="2902")


@pytest.mark.parametrize("name", ["b06", "b01"], ids=["its own runbook", "another runbook"])
def test_a_broken_runbook_is_named_and_every_check_and_the_verdict_stay(
    folder: Path, name: str, caplog: pytest.LogCaptureFixture
) -> None:
    (folder / "new-service.md").write_bytes(b"secret-value \xff\xfe")

    result = investigate(name, folder)

    assert result.conclusion is not None
    assert "'new-service.md': is not UTF-8 text" in str(result.conclusion.problem)
    assert "not known whether a runbook fits" in str(result.conclusion.problem)
    assert result.conclusion.text is None
    assert without_conclusion(result) == investigate(name, None)
    assert "secret-value" not in caplog.text + str(result.conclusion)


def test_a_broken_folder_is_logged_once_as_an_error_and_not_for_every_alert(
    folder: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (folder / "new-service.md").write_bytes(b"\xff\xfe")

    checklist = checklist_with(folder)
    logged = [(item.levelno, item.getMessage()) for item in caplog.records]
    results = [score.investigate_case(case, checklist) for case in CASES.values()]

    assert logged == [
        (logging.ERROR, "Runbooks cannot be used: 'new-service.md': is not UTF-8 text")
    ]
    assert len(caplog.records) == 1
    assert all("new-service.md" in str(result.conclusion.problem) for result in results)


@pytest.mark.parametrize("broken", [False, True], ids=["good folder", "broken folder"])
def test_the_folder_is_read_once_and_not_for_every_alert(folder: Path, *, broken: bool) -> None:
    if broken:
        (folder / "new-service.md").write_bytes(b"\xff\xfe")
    checklist = checklist_with(folder)
    alerts = [case.start for case in CASES.values()]
    before = [checklist.conclusion_for(alert) for alert in alerts]

    # Any later read of the folder now gives another conclusion.
    shutil.rmtree(folder)

    assert [checklist.conclusion_for(alert) for alert in alerts] == before


def test_a_missing_folder_is_a_problem_in_the_result(tmp_path: Path) -> None:
    result = investigate("b01", tmp_path / "missing")

    assert result.conclusion is not None
    assert "'missing': cannot be read" in str(result.conclusion.problem)


@pytest.mark.parametrize("fields", [{"rule_id": "secret-value"}, {}], ids=["wrong", "missing"])
def test_an_alert_without_a_rule_number_is_a_problem_and_not_none(
    fields: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    alert = CASES["b01"].start.model_copy(update={"fields": fields})

    conclusion = checklist_with(FOLDER).conclusion_for(alert)

    assert conclusion is not None
    assert "no valid rule number" in str(conclusion.problem)
    assert f"alert={alert.ref.source_id!r}" in caplog.text
    assert "secret-value" not in caplog.text + str(conclusion)


# The link to the file


def links_for(folder: Path, rule: str, address: str | None) -> tuple[str | None, ...]:
    """The links in the conclusion for an alert of the rule."""
    alert = CASES["b01"].start.model_copy(update={"fields": {"rule_id": rule}})
    conclusion = checklist_with(folder, RunbookSettings(url=address)).conclusion_for(alert)
    assert conclusion is not None
    assert conclusion.problem is None
    return tuple(guide.link for guide in conclusion.guides)


@pytest.mark.parametrize("name", CASES)
def test_every_building_case_links_to_its_runbooks_and_nothing_else_changes(name: str) -> None:
    settings = RunbookSettings(url="https://wiki.internal/runbooks")
    result = score.investigate_case(CASES[name], checklist_with(FOLDER, settings))
    plain = investigate(name)

    assert result.conclusion is not None
    assert plain.conclusion is not None
    assert result.conclusion.guides == tuple(
        guide.model_copy(update={"link": f"https://wiki.internal/runbooks/{guide.file_name}"})
        for guide in plain.conclusion.guides
    )
    assert result.conclusion.text == plain.conclusion.text
    assert without_conclusion(result) == without_conclusion(plain)


@pytest.mark.parametrize("settings", [None, RunbookSettings()], ids=["not given", "no address"])
def test_without_an_address_there_is_no_link_and_no_error(
    settings: RunbookSettings | None, caplog: pytest.LogCaptureFixture
) -> None:
    conclusion = checklist_with(FOLDER, settings).conclusion_for(CASES["b06"].start)

    assert conclusion is not None
    assert conclusion.problem is None
    assert [(guide.file_name, guide.link) for guide in conclusion.guides] == [
        ("changed-file.md", None),
        ("new-service.md", None),
    ]
    assert caplog.records == []


@pytest.mark.parametrize("address", ["https://wiki.internal/a", "https://wiki.internal/a/"])
def test_a_slash_at_the_end_of_the_address_gives_the_same_link(address: str) -> None:
    assert links_for(FOLDER, "40112", address) == (
        "https://wiki.internal/a/login-after-failures.md",
    )


@pytest.mark.parametrize(
    ("file_name", "encoded"),
    [
        ("new service.md", "new%20service.md"),
        ("new?a=1&b#c.md", "new%3Fa%3D1%26b%23c.md"),
        ("50%.md", "50%25.md"),
        ("caf\u00e9.md", "caf%C3%A9.md"),
        ("javascript:x.md", "javascript%3Ax.md"),
        ("user:word@host.md", "user%3Aword%40host.md"),
        ("..x.md", "..x.md"),
        ("..\\..\\x.md", "..%5C..%5Cx.md"),
        ("..%2f..%2fx.md", "..%252f..%252fx.md"),
        ("%2e%2e.md", "%252e%252e.md"),
    ],
)
def test_a_file_name_is_encoded_and_stays_under_the_address(
    folder: Path, file_name: str, encoded: str
) -> None:
    replace_list(folder, "**Rules:** 2902")
    (folder / "new-service.md").rename(folder / file_name)

    (link,) = links_for(folder, "2902", "https://wiki.internal/a")

    assert link == f"https://wiki.internal/a/{encoded}"
    # Pydantic reads an address as a browser does, which would take out a part such as "..".
    assert str(AnyHttpUrl(link)) == link
    assert unquote(urlsplit(link).path) == f"/a/{file_name}"


def test_a_slash_in_a_file_name_is_encoded() -> None:
    # No file on Linux has such a name, so the function is called directly.
    link = _link("https://wiki.internal/a", "../b/x.md")

    assert link == "https://wiki.internal/a/..%2Fb%2Fx.md"


def test_a_file_name_that_is_not_utf_8_is_a_problem_and_not_a_crash(folder: Path) -> None:
    (folder / "new-service.md").rename(folder / os.fsdecode(b"new-\xff.md"))

    conclusion = checklist_with(
        folder, RunbookSettings(url="https://wiki.internal")
    ).conclusion_for(CASES["b01"].start)

    assert conclusion is not None
    assert "file_name" in str(conclusion.problem)
