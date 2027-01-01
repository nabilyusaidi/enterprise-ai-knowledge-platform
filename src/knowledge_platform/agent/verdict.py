"""Suggests a verdict from the results of the checks. A person decides."""

import logging
from datetime import datetime

from knowledge_platform.core import (
    CaseFile,
    CheckResult,
    CheckStatus,
    Citation,
    DataAge,
    Proof,
    ReadOnlyModel,
    Record,
    RecordCount,
    RecordQuery,
    Rule,
    RuleProof,
    VerdictRules,
    describe_crash,
)

logger = logging.getLogger(__name__)


class Suggestion(ReadOnlyModel):
    verdict: str
    proofs: tuple[RuleProof, ...] = ()
    missing: tuple[str, ...] = ()


class _Judged(ReadOnlyModel):
    """What a group of rules gave. `invalid` and `crashed` hold the names of rules."""

    met: tuple[RuleProof, ...]
    invalid: tuple[str, ...]
    crashed: tuple[str, ...]

    @property
    def problems(self) -> tuple[str, ...]:
        return (
            *(f"The rule {name} cited something that does not prove it" for name in self.invalid),
            *(f"The rule {name} could not be checked" for name in self.crashed),
        )


def suggest_verdict(
    record: Record,
    results: tuple[CheckResult, ...],
    rules: VerdictRules,
    age: DataAge,
    *,
    has_place: bool,
) -> Suggestion:
    """Harmful needs one proof. Harmless needs a pattern, full checks and nothing blocking it."""
    case = CaseFile(record=record, results=results)
    harmful = _judge(rules.harmful, case, checks_must_be_full=True)
    if harmful.invalid:
        # The fault is in our own rules, so nothing they say is certain.
        return Suggestion(
            verdict=rules.undecided_verdict, proofs=harmful.met, missing=harmful.problems
        )
    if harmful.met:
        return Suggestion(
            verdict=rules.harmful_verdict, proofs=harmful.met, missing=harmful.problems
        )
    harmless = _judge(rules.harmless, case)
    blocks = _judge(rules.blocks, case)
    problems = (*harmful.problems, *harmless.problems, *blocks.problems)
    blocking = tuple(item.proof.reason for item in blocks.met)
    if not harmless.met:
        nothing = "No rule or harmless pattern fits what was found"
        failed = tuple(
            f"The check {result.name} failed"
            for result in results
            if result.status is CheckStatus.FAILED
        )
        missing = (*problems, *failed, *blocking, nothing)
        return Suggestion(verdict=rules.undecided_verdict, missing=missing)
    if age.newest_visible is None or (has_place and age.newest_in_place is None):
        problems = (*problems, "The time of the newest record is not known")
    gaps = {item.rule: _gaps(item, rules, results, age) for item in harmless.met}
    complete = tuple(item for item in harmless.met if not gaps[item.rule])
    if problems or blocking or not complete:
        # One pattern with all its checks is enough, so gaps count only when every one has some.
        shown = () if complete else dict.fromkeys(gap for found in gaps.values() for gap in found)
        return Suggestion(verdict=rules.undecided_verdict, missing=(*problems, *blocking, *shown))
    return Suggestion(verdict=rules.harmless_verdict, proofs=complete)


def _judge(
    rules: tuple[Rule, ...], case: CaseFile, *, checks_must_be_full: bool = False
) -> _Judged:
    """Judge every rule. For a harmless pattern `_gaps` says which named check is not full."""
    met: tuple[RuleProof, ...] = ()
    invalid: tuple[str, ...] = ()
    crashed: tuple[str, ...] = ()
    for rule in rules:
        try:
            proof = rule.judge(case)
        except Exception as error:  # noqa: BLE001
            # Record content decides what a rule meets, and the other rules must still be judged.
            logger.warning("Rule failed rule=%s error=%s", rule.name, describe_crash(error))
            crashed = (*crashed, rule.name)
            continue
        if proof is None:
            continue
        if not isinstance(proof, Proof):
            logger.warning("Rule returned the wrong type rule=%s", rule.name)
            crashed = (*crashed, rule.name)
        elif _is_valid(proof, case, checks_must_be_full=checks_must_be_full):
            met = (*met, RuleProof(rule=rule.name, proof=proof))
        else:
            logger.error("Rule has a wrong citation rule=%s", rule.name)
            invalid = (*invalid, rule.name)
    return _Judged(met=met, invalid=invalid, crashed=crashed)


def _is_valid(proof: Proof, case: CaseFile, *, checks_must_be_full: bool) -> bool:
    """Every citation is part of this investigation, and every named check applied to it."""
    evidence = {
        item.citation
        for result in case.results
        for search in result.searches
        for item in search.evidence
    }
    known = evidence | {Citation(ref=case.record.ref)}
    usable = {
        result.name
        for result in case.results
        if result.status is not CheckStatus.DID_NOT_APPLY
        and not (checks_must_be_full and result.incomplete)
    }
    return set(proof.citations) <= known and set(proof.checks) <= usable


def _gaps(
    pattern: RuleProof, rules: VerdictRules, results: tuple[CheckResult, ...], age: DataAge
) -> tuple[str, ...]:
    """What is missing in the checks that this pattern and the blocks need."""
    own = (rule for rule in rules.harmless if rule.name == pattern.rule)
    needs = {name for rule in (*own, *rules.blocks) for name in rule.needs}
    named = set(pattern.proof.checks)
    gaps = (_gap(result, age) for result in results if result.name in needs | named)
    return tuple(gap for gap in gaps if gap is not None)


def _gap(result: CheckResult, age: DataAge) -> str | None:
    if result.status is CheckStatus.DID_NOT_APPLY or result.supports_harmless:
        return None
    if result.status is CheckStatus.FAILED:
        return f"The check {result.name} failed"
    if result.incomplete:
        return f"The check {result.name} is incomplete"
    if any(_ends_after(item.search, age.checked_at) for item in result.searches):
        return f"The time range of the check {result.name} is not over yet"
    return (
        f"The check {result.name} is not known up to the end of its time range."
        " Try again when something newer has arrived"
    )


def _ends_after(search: object, moment: datetime) -> bool:
    query = search.query if isinstance(search, RecordCount) else search
    return (
        isinstance(query, RecordQuery)
        and query.occurred_before is not None
        and query.occurred_before > moment
    )
