from datetime import UTC, datetime, timedelta

import pytest
from attached_errors import text_of_error_and_attached
from pydantic import ValidationError

from knowledge_platform.core import (
    AgeLimits,
    CaseFile,
    Check,
    CheckError,
    Checklist,
    CheckPlan,
    CheckResult,
    CheckStatus,
    Conclusion,
    Guide,
    Proof,
    Record,
    RecordEvidence,
    RecordQuery,
    Rule,
    SearchOutcome,
    SourceRef,
    Verdict,
    VerdictRules,
)

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
SEARCH = RecordQuery(access_labels=frozenset({"soc"}), source="sensors", limit=5)


def reading(source_id: str, occurred_at: datetime | None = NOW) -> Record:
    return Record(
        ref=SourceRef(source="sensors", instance="lab", source_id=source_id),
        kind="reading",
        title="Reading",
        occurred_at=occurred_at,
        access_label="soc",
    )


def found(*records: Record) -> CheckResult:
    evidence = tuple(RecordEvidence(record=record) for record in records)
    return CheckResult(
        name="nearby",
        question="What else?",
        status=CheckStatus.FOUND,
        searches=(SearchOutcome(search=SEARCH, evidence=evidence, in_time=True),),
    )


def rule(name: str, *needs: str) -> Rule:
    return Rule(name=name, description="A rule", needs=frozenset(needs), judge=lambda case: None)


def rules(**changes: object) -> VerdictRules:
    values: dict[str, object] = {
        "harmful_verdict": "fault",
        "harmless_verdict": "normal",
        "undecided_verdict": "ask",
        "harmful": (rule("too_hot"),),
        "harmless": (rule("test_run", "nearby"),),
    }
    return VerdictRules.model_validate(values | changes)


def make_checklist(verdict_rules: VerdictRules) -> Checklist:
    return Checklist(
        source="sensors",
        kind="reading",
        checks=(Check(name="nearby", question="What?", planner=lambda given: CheckPlan()),),
        verdicts=tuple(Verdict(name=name, description="x") for name in ("fault", "normal", "ask")),
        rules=verdict_rules,
        instructions="Judge the reading.",
    )


def test_a_case_holds_each_record_once_and_oldest_first() -> None:
    start, before, undated = (
        reading("2"),
        reading("1", NOW - timedelta(hours=1)),
        reading("3", None),
    )
    case = CaseFile(record=start, results=(found(start, before, undated), found(before)))

    assert [record.ref.source_id for record in case.records] == ["1", "2"]


@pytest.mark.parametrize(
    "changes",
    [
        {"problem": "refused"},
        {"has_more": True},
        {"unreadable": 1},
    ],
)
def test_a_search_that_missed_something_is_incomplete(changes: dict[str, object]) -> None:
    result = found(reading("1"))
    outcome = result.searches[0].model_copy(update=changes)

    assert result.supports_harmless
    assert not result.model_copy(update={"searches": (outcome,)}).supports_harmless


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"harmful_verdict": "other"}, "other"),
        ({"harmless_verdict": "ask"}, "more than once"),
        ({"blocks": (rule("too_hot"),)}, "too_hot"),
        ({"blocks": (rule("wet", "humidity"),)}, "humidity"),
    ],
)
def test_rules_must_fit_the_checklist(changes: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        make_checklist(rules(**changes))


def test_a_proof_needs_a_citation() -> None:
    with pytest.raises(ValidationError, match="citations"):
        Proof(reason="It was hot", citations=())


@pytest.mark.parametrize("too_old", [timedelta(0), timedelta(days=2)])
def test_the_limit_for_old_data_has_bounds(too_old: timedelta) -> None:
    with pytest.raises(ValidationError, match="too_old"):
        AgeLimits(too_old=too_old)


GUIDE = Guide(name="Too warm", steps="Open a window.", file_name="warm.md")


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({}, "either a text or a problem"),
        ({"text": "One guide", "problem": "Not known"}, "either a text or a problem"),
        ({"problem": "Not known", "guides": (GUIDE,)}, "cannot have guides"),
    ],
    ids=["nothing", "both", "guides with a problem"],
)
def test_a_conclusion_is_known_or_has_a_problem(values: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Conclusion.model_validate(values)


def test_a_guide_can_have_a_link_and_needs_none() -> None:
    linked = GUIDE.model_copy(update={"link": "https://wiki.internal/warm.md"})

    assert GUIDE.link is None
    assert linked.link == "https://wiki.internal/warm.md"
    with pytest.raises(ValidationError, match="link"):
        GUIDE.model_copy(update={"link": " "})


@pytest.mark.parametrize(
    "link",
    [
        "http://wiki",
        "https://wiki.internal:8443/a%20b/warm.md?page=1#steps",
        "https://[::1]/user@home.md",
    ],
)
def test_a_guide_accepts_an_http_link(link: str) -> None:
    guide = Guide(name="Too warm", steps="Open a window.", file_name="warm.md", link=link)

    assert guide.link == link


@pytest.mark.parametrize(
    "link",
    [
        "javascript:alert('secret')",
        "javascript://host/%0aalert('secret')",
        "data:text/html,secret",
        "ftp://host/secret",
        "//host/secret",
        "secret.md",
        "https:///secret",
        "https://:443/secret",
        "https://host:99999/secret",
        "https://user:secret@host/x",
        "https://secret@host/x",
        "https://@host/secret",
        "https://host\\@other/secret",
        "https://host/secret word",
        " https://host/secret",
        "https://host/secret\n",
        "https://host/\r\nsecret",
        "java\nscript:alert('secret')",
        "https://host/\tsecret",
        "https://host/secret\x7f",
        "https://host/secret\u00a0",
        "https://host/\u202esecret",
    ],
)
def test_a_guide_refuses_another_link_without_showing_it(link: str) -> None:
    with pytest.raises(ValidationError, match="must be an http or https address") as caught:
        Guide(name="Too warm", steps="Open a window.", file_name="warm.md", link=link)

    assert "secret" not in str(caught.value) + repr(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_a_checklist_without_a_conclusion_has_none() -> None:
    assert make_checklist(rules()).conclusion_for(reading("1")) is None


def test_the_error_of_a_conclusion_keeps_no_text_from_the_record() -> None:
    def crash(record: Record) -> Conclusion:
        raise KeyError("secret-value")

    checklist = make_checklist(rules()).model_copy(update={"conclude": crash})

    with pytest.raises(CheckError, match="the conclusion failed: KeyError at") as caught:
        checklist.conclusion_for(reading("1"))
    assert "secret-value" not in text_of_error_and_attached(caught.value)
