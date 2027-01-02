"""The words for the searches of the checks. They must not change what is searched or decided."""

import hashlib
import json
import re
from pathlib import Path

import pytest
from wazuh_indexer import load_script
from wazuh_investigation import MAIL, NOON, OUTSIDE, failures, investigate_alerts, sign_in
from wazuh_samples import SAMPLES_FOLDER

from knowledge_platform.agent.sentences import write_sentences
from knowledge_platform.core import CheckPlan, Investigation, RecordCount, RecordQuery
from knowledge_platform.packs.wazuh import checks

score = load_script(
    Path(__file__).resolve().parents[1] / "deploy" / "wazuh" / "test-alerts" / "score.py"
)
BUILDING = SAMPLES_FOLDER / "test-alerts" / "building"
CASES = {case.name: case for case in score.read_cases(BUILDING)}
CHECKLIST = score.read_checklist(BUILDING)
# The verdict, the status and counts of each check, and the SHA-256 of the exact searches.
RESULTS = json.loads(Path(__file__).with_name("wazuh_building_results.json").read_text("utf-8"))
# The longest ones are about a range with midnight in it.
AIM, LONGEST = 160, 210


def exact(search: RecordQuery | RecordCount) -> dict[str, object]:
    query = search.query if isinstance(search, RecordCount) else search
    values = query.model_dump(mode="json")
    sets = {name: sorted(values[name]) for name in ("access_labels", "kinds") if values.get(name)}
    return values | sets | {"is_count": isinstance(search, RecordCount)}


def summary(found: Investigation) -> dict[str, object]:
    searches = [[exact(item.search) for item in result.searches] for result in found.results]
    return {
        "verdict": found.verdict,
        "checks": {
            result.name: " ".join([result.status, *(str(item.count) for item in result.searches)])
            for result in found.results
        },
        "searches": hashlib.sha256(json.dumps(searches, sort_keys=True).encode()).hexdigest(),
    }


@pytest.mark.parametrize("name", CASES)
def test_the_searches_counts_and_verdict_stay_the_same(name: str) -> None:
    assert summary(score.investigate_case(CASES[name], CHECKLIST)) == RESULTS[name]


@pytest.mark.parametrize("name", CASES)
def test_the_words_change_no_result(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def without_words(
        *described: tuple[str, RecordQuery | RecordCount], facts: tuple[str, ...] = ()
    ) -> CheckPlan:
        return CheckPlan(facts=facts, searches=tuple(search for _, search in described))

    with_words = score.investigate_case(CASES[name], CHECKLIST)
    monkeypatch.setattr(checks, "_plan", without_words)
    bare = score.investigate_case(CASES[name], CHECKLIST)

    assert not any(item.description for result in bare.results for item in result.searches)
    assert (bare.verdict, bare.proofs, bare.missing) == (
        with_words.verdict,
        with_words.proofs,
        with_words.missing,
    )


@pytest.mark.parametrize("name", CASES)
def test_a_person_can_read_every_sentence(name: str) -> None:
    found = score.investigate_case(CASES[name], CHECKLIST)
    searches = [item for result in found.results for item in result.searches]
    sentences = write_sentences(found).offered
    words = tuple(f"{item.description}, " for item in searches)
    about_searches = [item.text for item in sentences if item.text.startswith(words)]
    internal = {check.name for check in CHECKLIST.checks if "_" in check.name}

    assert all(item.description for item in searches)
    assert len(sentences) == len(searches) + sum(len(item.facts) for item in found.results)
    assert max(map(len, about_searches)) <= LONGEST
    assert sum(len(text) > AIM for text in about_searches) <= len(about_searches) / 5
    for item in searches:
        # The number of a rule or the name of an activity means nothing to a person.
        assert not re.search(r"\b\d{4,6}\b|_", item.description)
    for sentence in sentences:
        assert not any(check in sentence.text for check in internal)
        assert sentence.citations or " no " in sentence.text or "can include" in sentence.text


def test_the_facts_about_the_rule_are_one_sentence() -> None:
    (case,) = [case for name, case in CASES.items() if name == "b01"]
    texts = [
        item.text
        for item in write_sentences(score.investigate_case(case, CHECKLIST)).offered
        if item.checks == ("rule",)
    ]

    assert texts == [
        "Rule 5712, level 10: sshd: brute force trying to get access to the system. Non existent"
        " user. Groups: syslog, sshd, authentication_failures. MITRE techniques: T1110."
        " Attack stages: Credential Access."
    ]


@pytest.mark.parametrize("is_sign_in", [True, False])
def test_no_sign_ins_cannot_be_read_as_nobody_signed_in(is_sign_in: bool) -> None:
    (failure,) = failures(NOON, MAIL, OUTSIDE, "tomas", 1)
    alert = sign_in(NOON, MAIL, OUTSIDE, "tomas") if is_sign_in else failure
    texts = [
        item.text
        for item in write_sentences(investigate_alerts(alert, ())).offered
        if item.text.startswith("Successful") and item.checks != ("on_source",)
    ]

    assert len(texts) >= 4
    for text in texts:
        assert (
            text.startswith("Successful SSH sign-ins besides the one in this alert, ")
            is is_sign_in
        )
