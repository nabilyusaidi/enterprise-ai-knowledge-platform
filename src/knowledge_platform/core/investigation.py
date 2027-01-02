"""The contract for investigating one record: checks, their results, and rules for a verdict.

A pack supplies the checks and the rules. The engine runs them and decides what a failed, cut-off
or outdated result allows.
"""

import re
from collections.abc import Callable
from datetime import timedelta
from enum import StrEnum
from typing import Annotated, Self

from pydantic import (
    AfterValidator,
    AnyHttpUrl,
    Field,
    Strict,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from knowledge_platform.core.base import ReadOnlyModel, describe_crash, reject_repeated
from knowledge_platform.core.fields import FieldName
from knowledge_platform.core.items import Record, RequiredText, UtcDatetime
from knowledge_platform.core.retrieval import (
    AccessLabels,
    Citation,
    DocumentQuery,
    Evidence,
    RecordEvidence,
    RecordQuery,
)
from knowledge_platform.core.tools import AccessLabelError

type Count = Annotated[int, Strict(), Field(ge=0)]

# The part before the path has no "@", so it cannot hold a user name or a password.
_HTTP_LINK = re.compile(r"https?://[^/?#@\\]+(?:[/?#].*)?")
_HTTP_URL = TypeAdapter(AnyHttpUrl)


def _check_link(value: str) -> str:
    # A control character or any space except " " is not printable.
    is_plain = value.isprintable() and " " not in value
    if is_plain and _HTTP_LINK.fullmatch(value) and _is_http_url(value):
        return value
    raise ValueError(
        "must be an http or https address with a host, without a user name, a password, spaces or"
        " control characters"
    )


def _is_http_url(value: str) -> bool:
    try:
        _HTTP_URL.validate_python(value)
    except ValidationError:
        return False
    return True


# A person clicks it on a page, so it must never run a script or hold a login.
type _HttpLink = Annotated[RequiredText, AfterValidator(_check_link)]


class CheckError(Exception):
    """A check could not be planned, the checks not put in order, or the conclusion not made.

    The report says so, and everything else still runs.
    """


class RecordCount(ReadOnlyModel):
    """Ask how many records match, without fetching them."""

    query: RecordQuery


type Search = RecordQuery | RecordCount | DocumentQuery


class CheckInput(ReadOnlyModel):
    """What a planner may use. `earlier` holds what the checks before this one found."""

    record: Record
    checked_at: UtcDatetime
    access_labels: AccessLabels
    earlier: tuple[Record, ...] = ()


class CheckPlan(ReadOnlyModel):
    """What one check needs: facts read from the record itself or from `earlier`, and searches.

    `sources` names the records besides the investigated one that the facts were read from.
    `descriptions` says for each search in a few words what it looks for, without its time range.
    `problem` is for a check that failed but must not change the verdict: its result is "found",
    with a fact that says so, and a person still sees that the check failed.
    """

    facts: tuple[RequiredText, ...] = ()
    searches: tuple[Search, ...] = ()
    descriptions: tuple[RequiredText, ...] = ()
    sources: tuple[Citation, ...] = ()
    problem: RequiredText | None = None

    @model_validator(mode="after")
    def _parts_fit_together(self) -> Self:
        if self.descriptions and len(self.descriptions) != len(self.searches):
            raise ValueError("needs one description for each search, or none")
        if self.problem is not None and (self.searches or not self.facts):
            raise ValueError("a plan with a problem needs a fact and no searches")
        return self

    @property
    def applies(self) -> bool:
        """False when the record lacks the fields this check needs. The report says so."""
        return bool(self.facts or self.searches)


class CheckStatus(StrEnum):
    """The result of a check. When several fit, the first one here counts."""

    DID_NOT_APPLY = "did_not_apply"
    FAILED = "failed"
    FOUND = "found"
    NOTHING_FOUND = "nothing_found"


class SearchOutcome(ReadOnlyModel):
    """One search and what it gave. `problem` is set when it failed.

    `count` is how many were found. For a list that was cut off, it is only what came back.

    `known_until` is the end of the range or the newest record, whichever is earlier, and None
    when that is not known. `in_time` is false when the range is not over yet, or ends too long
    after the newest record. `description` says in words what the search looks for.
    """

    search: Search
    description: RequiredText | None = None
    count: Count | None = None
    evidence: tuple[Evidence, ...] = ()
    has_more: bool = False
    unreadable: Count = 0
    problem: RequiredText | None = None
    known_until: UtcDatetime | None = None
    in_time: bool = False

    @property
    def incomplete(self) -> bool:
        return self.problem is not None or self.has_more or self.unreadable > 0


class CheckResult(ReadOnlyModel):
    """`text` is the result in words, for a person. No rule uses it.

    `sources` names the records besides the investigated one that the facts were read from.
    `problem` says why the check has no answer. Its status is then "failed", or "found" when the
    check must not change the verdict.
    """

    name: FieldName
    question: RequiredText
    status: CheckStatus
    text: RequiredText | None = None
    facts: tuple[RequiredText, ...] = ()
    sources: tuple[Citation, ...] = ()
    searches: tuple[SearchOutcome, ...] = ()
    problem: RequiredText | None = None
    known_until: UtcDatetime | None = None

    @property
    def incomplete(self) -> bool:
        return self.status is CheckStatus.FAILED or any(item.incomplete for item in self.searches)

    @property
    def supports_harmless(self) -> bool:
        """True when nothing is missing, so the result can help to show that all is well."""
        return not self.incomplete and all(item.in_time for item in self.searches)

    @property
    def records(self) -> tuple[Record, ...]:
        return tuple(
            item.record
            for search in self.searches
            for item in search.evidence
            if isinstance(item, RecordEvidence)
        )


class Check(ReadOnlyModel):
    """`describe` puts the result of this check into words, whatever its status. It is optional."""

    name: FieldName
    question: RequiredText
    planner: Callable[[CheckInput], CheckPlan]
    describe: Callable[[Record, CheckResult], str] | None = None

    def plan(self, given: CheckInput) -> CheckPlan:
        """Return the searches for this record.

        Raises AccessLabelError when the record or a search has a label that was not given, and
        CheckError when the planner fails or returns something else than a plan.
        """
        if given.record.access_label not in given.access_labels:
            raise AccessLabelError(f"{self.name} was given a record with a label not allowed")
        try:
            plan = self.planner(given)
        except Exception as error:  # noqa: BLE001
            # Record content decides what the planner meets, and the other checks must still run.
            raise CheckError(f"{self.name} failed: {describe_crash(error)}") from None
        if not isinstance(plan, CheckPlan):
            raise CheckError(f"{self.name} did not return a plan")
        for search in plan.searches:
            query = search.query if isinstance(search, RecordCount) else search
            if not query.access_labels <= given.access_labels:
                raise AccessLabelError(f"{self.name} searches with a label not allowed")
        return plan


class AgeLimits(ReadOnlyModel):
    """`too_old` is the gap from which data counts as outdated. A time further in the future than
    `clock_difference` is not believed."""

    too_old: timedelta = Field(
        default=timedelta(minutes=60), ge=timedelta(minutes=1), le=timedelta(days=1)
    )
    clock_difference: timedelta = Field(
        default=timedelta(minutes=5), ge=timedelta(0), le=timedelta(minutes=30)
    )


class DataAge(ReadOnlyModel):
    """The time of the newest record the person may see. None means that it is not known."""

    checked_at: UtcDatetime
    newest_visible: UtcDatetime | None
    newest_in_place: UtcDatetime | None


class CaseFile(ReadOnlyModel):
    """Everything the rules may look at. `results` are in the order of the checks."""

    record: Record
    results: tuple[CheckResult, ...]

    @property
    def records(self) -> tuple[Record, ...]:
        """The investigated record and everything found, each one once, oldest first."""
        found = {self.record.ref: self.record}
        for result in self.results:
            for record in result.records:
                found.setdefault(record.ref, record)
        dated = (record for record in found.values() if record.occurred_at is not None)
        return tuple(sorted(dated, key=lambda record: (record.occurred_at, record.ref.source_id)))


class Proof(ReadOnlyModel):
    """Why a rule is met. `checks` names the checks it rests on besides the cited records."""

    reason: RequiredText
    citations: Annotated[tuple[Citation, ...], Field(min_length=1)]
    checks: tuple[FieldName, ...] = ()


class Rule(ReadOnlyModel):
    """Returns a proof when it is met, or None.

    `needs` names the checks that must have run in full. The engine looks at it only for a harmless
    pattern and for what blocks one.
    """

    name: FieldName
    description: RequiredText
    needs: frozenset[FieldName] = frozenset()
    judge: Callable[[CaseFile], Proof | None]


class Verdict(ReadOnlyModel):
    name: FieldName
    description: RequiredText


class VerdictRules(ReadOnlyModel):
    """How a verdict follows from the results. Each of the three names a verdict of the checklist.

    `harmful`: one rule that is met is enough. `harmless`: one pattern that is met, with nothing in
    `blocks` met and every needed check complete. Everything else is `undecided`.
    """

    harmful_verdict: FieldName
    harmless_verdict: FieldName
    undecided_verdict: FieldName
    harmful: tuple[Rule, ...]
    harmless: tuple[Rule, ...]
    blocks: tuple[Rule, ...] = ()


class Guide(ReadOnlyModel):
    """Written steps for a person, and the file they are in. Nothing carries them out.

    `link` is the address where a person can open the file, or None when it has none.
    """

    name: RequiredText
    steps: RequiredText
    file_name: RequiredText
    link: _HttpLink | None = None


class Conclusion(ReadOnlyModel):
    """What a person can do next. It is advice, and no check, rule or claim uses it.

    `text` says in words what was found, also when there is no guide. `problem` is set in its
    place when that is not known, so that a failure never looks like "no guide".
    """

    text: RequiredText | None = None
    guides: tuple[Guide, ...] = ()
    problem: RequiredText | None = None

    @model_validator(mode="after")
    def _is_known_or_a_problem(self) -> Self:
        if (self.text is None) == (self.problem is None):
            raise ValueError("a conclusion needs either a text or a problem")
        if self.problem is not None and self.guides:
            raise ValueError("a conclusion with a problem cannot have guides")
        return self


class Checklist(ReadOnlyModel):
    """How to investigate one kind of record. Every check always runs.

    They run as listed, unless `order` gives the names of all checks in another order for a record.
    `place_field` names the field with the machine or other place a record is about. The age of
    the data is measured for that place too. `conclude` says what a person can do next.
    """

    source: RequiredText
    kind: RequiredText
    checks: Annotated[tuple[Check, ...], Field(min_length=1)]
    order: Callable[[Record], tuple[FieldName, ...]] | None = None
    verdicts: Annotated[tuple[Verdict, ...], Field(min_length=2)]
    rules: VerdictRules | None = None
    place_field: FieldName | None = None
    conclude: Callable[[Record], Conclusion] | None = None
    instructions: RequiredText

    @model_validator(mode="after")
    def _names_fit_together(self) -> Self:
        checks = {check.name for check in self.checks}
        verdicts = {verdict.name for verdict in self.verdicts}
        reject_repeated("check", (check.name for check in self.checks))
        reject_repeated("verdict", (verdict.name for verdict in self.verdicts))
        if self.rules is None:
            return self
        rules = (*self.rules.harmful, *self.rules.harmless, *self.rules.blocks)
        reject_repeated("rule", (rule.name for rule in rules))
        named = (
            self.rules.harmful_verdict,
            self.rules.harmless_verdict,
            self.rules.undecided_verdict,
        )
        reject_repeated("verdict of the rules", named)
        if unknown := sorted(set(named) - verdicts):
            raise ValueError(f"rules for a verdict the checklist does not have: {unknown}")
        if unknown := sorted({name for rule in rules for name in rule.needs} - checks):
            raise ValueError(f"rules need a check the checklist does not have: {unknown}")
        return self

    def checks_for(self, record: Record) -> tuple[Check, ...]:
        """The checks in the order for this record.

        Raises CheckError when `order` fails, or does not return a tuple with every check once.
        """
        if self.order is None:
            return self.checks
        checks = {check.name: check for check in self.checks}
        crash = None
        try:
            names = self.order(record)
            # A set has another order in each run, so only a tuple is accepted.
            is_complete = (
                isinstance(names, tuple)
                and len(names) == len(checks)
                and set(names) == set(checks)
            )
        except Exception as error:  # noqa: BLE001
            # Record content decides what the function meets, and the checks must still run.
            crash = describe_crash(error)
        # Raised here, because an error raised above would keep the first one and its text.
        if crash is not None:
            raise CheckError(f"the order of the checks failed: {crash}")
        if not is_complete:
            raise CheckError("the order of the checks is not a tuple that names every check once")
        return tuple(checks[name] for name in names)

    def conclusion_for(self, record: Record) -> Conclusion | None:
        """What a person can do next, or None when the checklist has no `conclude`.

        Raises CheckError when `conclude` fails or returns something else than a conclusion.
        """
        if self.conclude is None:
            return None
        crash = None
        try:
            conclusion = self.conclude(record)
        except Exception as error:  # noqa: BLE001
            # Record content decides what the function meets, and the results must be kept.
            crash = describe_crash(error)
        # Raised here, because an error raised above would keep the first one and its text.
        if crash is not None:
            raise CheckError(f"the conclusion failed: {crash}")
        if not isinstance(conclusion, Conclusion):
            raise CheckError("the function for the conclusion did not return one")
        return conclusion


class RuleProof(ReadOnlyModel):
    """A rule that was met, with its proof."""

    rule: FieldName
    proof: Proof


class Investigation(ReadOnlyModel):
    """The results of one investigation and the verdict that code suggests. A person decides.

    `missing` says why no other verdict could be suggested. `conclusion` is None when the checklist
    gives none.
    """

    record: Record
    data_age: DataAge
    results: tuple[CheckResult, ...]
    verdict: FieldName
    proofs: tuple[RuleProof, ...] = ()
    missing: tuple[RequiredText, ...] = ()
    warnings: tuple[RequiredText, ...] = ()
    conclusion: Conclusion | None = None
