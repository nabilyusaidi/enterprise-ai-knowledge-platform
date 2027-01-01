from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from knowledge_platform.core import (
    AgeLimits,
    CaseFile,
    Check,
    Checklist,
    CheckPlan,
    CheckResult,
    CheckStatus,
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
