"""Runs the checks of a checklist on one record. The rules are in docs/architecture.md."""

import asyncio
import logging
from datetime import datetime, timedelta

from knowledge_platform.agent.verdict import suggest_verdict
from knowledge_platform.core import (
    AccessLabelError,
    AgeLimits,
    Check,
    CheckError,
    CheckInput,
    Checklist,
    CheckResult,
    CheckStatus,
    Citation,
    Conclusion,
    DataAge,
    Evidence,
    Filter,
    FilterOperator,
    Investigation,
    Record,
    RecordCount,
    RecordEvidence,
    RecordQuery,
    RetrievalError,
    Retriever,
    SearchOutcome,
    SearchResults,
    TemporaryRetrievalError,
    describe_crash,
)

logger = logging.getLogger(__name__)

# For all searches of one investigation together, so a silent source is not waited for each time.
TIME_LIMIT = timedelta(seconds=60)

type Search = RecordQuery | RecordCount

_REFUSED = "The search was refused"
_TRY_AGAIN = "The search did not finish. Try again later"
_WRONG_TYPE = "The search returned something unexpected"
_WRONG_LABEL = "The search returned something this person may not see"
_ONLY_UNREADABLE = "Only items that cannot be read came back"
_NO_CONCLUSION = (
    "The steps for what to do next could not be shown, because of a fault in the platform."
    " This does not mean that there are none"
)
_NO_TEXT = "This result could not be put into words. Look at its searches"


async def investigate(
    record: Record,
    checklist: Checklist,
    retriever: Retriever,
    access_labels: frozenset[str],
    *,
    checked_at: datetime,
    data_age: DataAge | None = None,
    limits: AgeLimits | None = None,
    time_limit: timedelta = TIME_LIMIT,
) -> Investigation:
    """Run every check, and suggest a verdict by the rules of the checklist.

    The checklist gives the order of the checks. When that fails, they run as listed, with a
    warning in the result. The conclusion comes last, so it cannot change a check or the verdict.

    `data_age` is measured unless it is given, which saved records need. A failed search or check
    is part of the result, and so is a search that `time_limit` left no time for. Raises
    AccessLabelError when the person may not see the record.
    """
    if record.access_label not in access_labels:
        raise AccessLabelError("the record has a label not allowed")
    if checklist.rules is None:
        raise ValueError("the checklist has no rules for a verdict")
    if (record.ref.source, record.kind) != (checklist.source, checklist.kind):
        raise ValueError("the checklist is for another kind of record")
    if data_age is not None and data_age.checked_at != checked_at:
        raise ValueError("the age of the data was measured at another time")
    limits = limits or AgeLimits()
    deadline = asyncio.get_running_loop().time() + time_limit.total_seconds()
    place = _place_of(record, checklist)
    age = data_age or await _measure_age(
        record,
        place,
        retriever,
        access_labels,
        checked_at=checked_at,
        limits=limits,
        deadline=deadline,
    )
    checks, order_warnings = _in_order(checklist, record)
    runner = _Runner(record, retriever, access_labels, age, place, limits, deadline)
    results: tuple[CheckResult, ...] = ()
    for check in checks:
        given = CheckInput(
            record=record,
            checked_at=age.checked_at,
            access_labels=access_labels,
            earlier=_distinct_records(results),
        )
        results = (*results, await runner.run(check, given))
    suggestion = suggest_verdict(
        record, results, checklist.rules, age, has_place=place is not None
    )
    return Investigation(
        record=record,
        data_age=age,
        results=results,
        verdict=suggestion.verdict,
        proofs=suggestion.proofs,
        missing=suggestion.missing,
        warnings=(*_warnings(age, has_place=place is not None, limits=limits), *order_warnings),
        conclusion=_conclusion(checklist, record),
    )


def _in_order(checklist: Checklist, record: Record) -> tuple[tuple[Check, ...], tuple[str, ...]]:
    try:
        return checklist.checks_for(record), ()
    except CheckError as error:
        logger.warning("Order of the checks failed error=%s", error)
        return checklist.checks, (f"The checks ran in their listed order: {error}",)


def _conclusion(checklist: Checklist, record: Record) -> Conclusion | None:
    """A problem that the checklist returns is not logged here: only the pack knows whether it is
    new, or one fault that every record meets."""
    try:
        return checklist.conclusion_for(record)
    except CheckError as error:
        logger.warning(
            "Conclusion failed instance=%.200r record=%.200r error=%s",
            record.ref.instance,
            record.ref.source_id,
            error,
        )
        return Conclusion(problem=_NO_CONCLUSION)


class _Runner:
    """Runs one check after the other, for one person and one investigated record."""

    def __init__(
        self,
        record: Record,
        retriever: Retriever,
        access_labels: frozenset[str],
        age: DataAge,
        place: Filter | None,
        limits: AgeLimits,
        deadline: float,
    ) -> None:
        self._record = record
        self._retriever = retriever
        self._access_labels = access_labels
        self._age = age
        self._place = place
        self._limits = limits
        self._deadline = deadline

    async def run(self, check: Check, given: CheckInput) -> CheckResult:
        return _with_text(check, self._record, await self._run(check, given))

    async def _run(self, check: Check, given: CheckInput) -> CheckResult:
        try:
            plan = check.plan(given)
        except (CheckError, AccessLabelError) as error:
            logger.warning("Check failed check=%s error=%s", check.name, type(error).__name__)
            return CheckResult(
                name=check.name,
                question=check.question,
                status=CheckStatus.FAILED,
                problem=str(error),
            )
        # One after the other, so that one investigation never floods the source.
        outcomes = [await self._search(check.name, search) for search in plan.searches]
        searches = tuple(
            outcome.model_copy(update={"description": description})
            for outcome, description in zip(
                outcomes, plan.descriptions or (None,) * len(outcomes), strict=True
            )
        )
        return CheckResult(
            name=check.name,
            question=check.question,
            status=_status(searches, applies=plan.applies),
            facts=plan.facts,
            sources=plan.sources,
            problem=plan.problem,
            searches=searches,
            known_until=_known_until(searches),
        )

    async def _search(self, check: str, search: Search) -> SearchOutcome:
        try:
            async with asyncio.timeout_at(self._deadline):
                outcome = await self._ask(search)
        except Exception as error:  # noqa: BLE001
            # One search that fails must not stop the others.
            logger.warning("Search failed check=%s error=%s", check, type(error).__name__)
            return SearchOutcome(search=search, problem=_problem(error))
        if outcome.problem is not None:
            logger.warning("Search failed check=%s problem=%s", check, outcome.problem)
            return outcome
        return outcome.model_copy(update=self._reach(search))

    async def _ask(self, search: Search) -> SearchOutcome:
        if isinstance(search, RecordCount):
            count = await self._retriever.count_records(search.query)
            # True counts as a whole number in Python.
            if type(count) is not int or count < 0:
                return SearchOutcome(search=search, problem=_WRONG_TYPE)
            return SearchOutcome(search=search, count=count)
        # The plan of a check can still hold a search over documents, which nothing can run.
        if not isinstance(search, RecordQuery):
            raise RetrievalError("only records can be searched")
        return self._outcome(search, await self._retriever.search_records(search))

    def _outcome(self, search: Search, found: object) -> SearchOutcome:
        if not isinstance(found, SearchResults) or not all(
            isinstance(item, RecordEvidence) for item in found.evidence
        ):
            return SearchOutcome(search=search, problem=_WRONG_TYPE)
        evidence: tuple[Evidence, ...] = found.evidence
        if any(item.access_label not in self._access_labels for item in evidence):
            return SearchOutcome(search=search, problem=_WRONG_LABEL)
        # The investigated record is known already, so it is not something that was found.
        own = Citation(ref=self._record.ref)
        others = tuple(item for item in evidence if item.citation != own)
        return SearchOutcome(
            search=search,
            count=len(others),
            evidence=others,
            has_more=found.has_more,
            unreadable=found.unreadable,
            problem=_ONLY_UNREADABLE if found.unreadable and not others else None,
        )

    def _reach(self, search: Search) -> dict[str, object]:
        """Up to what time the result is known, and whether that is far enough."""
        query = search.query if isinstance(search, RecordCount) else search
        checked_at = self._age.checked_at
        newest = self._newest_for(query)
        if newest is None:
            return {"known_until": None, "in_time": False}
        end = query.occurred_before or checked_at
        return {
            "known_until": min(end, newest, checked_at),
            "in_time": end <= checked_at and end - newest < self._limits.too_old,
        }

    def _newest_for(self, query: RecordQuery) -> datetime | None:
        """The newest record that says how far this search can be trusted."""
        place, age = self._place, self._age
        if place is None or _only_elsewhere(query, place):
            return age.newest_visible
        if place in query.filters or age.newest_in_place is None or age.newest_visible is None:
            return age.newest_in_place
        # A search over all places covers this one too, which can be silent while others send.
        return min(age.newest_in_place, age.newest_visible)


def _with_text(check: Check, record: Record, result: CheckResult) -> CheckResult:
    """A text that cannot be made changes nothing else about the result."""
    if check.describe is None:
        return result
    try:
        text = check.describe(record, result)
        if text is None:
            raise TypeError("no text")
        return result.model_copy(update={"text": text})
    except Exception as error:  # noqa: BLE001
        logger.warning("Text failed check=%s error=%s", check.name, describe_crash(error))
        return result.model_copy(update={"text": _NO_TEXT})


def _problem(error: Exception) -> str:
    if isinstance(error, TemporaryRetrievalError | TimeoutError):
        return _TRY_AGAIN
    if isinstance(error, RetrievalError):
        return _REFUSED
    return f"The search failed unexpectedly: {describe_crash(error)}"


def _only_elsewhere(query: RecordQuery, place: Filter) -> bool:
    values = (
        item.value if isinstance(item.value, tuple) else (item.value,)
        for item in query.filters
        if item.field == place.field
    )
    return any(place.value not in value for value in values)


def _status(searches: tuple[SearchOutcome, ...], *, applies: bool) -> CheckStatus:
    if not applies:
        return CheckStatus.DID_NOT_APPLY
    if any(search.problem is not None for search in searches):
        return CheckStatus.FAILED
    if not searches or any(
        search.evidence or search.count or search.has_more for search in searches
    ):
        return CheckStatus.FOUND
    return CheckStatus.NOTHING_FOUND


def _known_until(searches: tuple[SearchOutcome, ...]) -> datetime | None:
    times = [item.known_until for item in searches]
    known = [time for time in times if time is not None]
    return min(known) if known and len(known) == len(times) else None


def _distinct_records(results: tuple[CheckResult, ...]) -> tuple[Record, ...]:
    found = {record.ref: record for result in results for record in result.records}
    return tuple(found.values())


def _place_of(record: Record, checklist: Checklist) -> Filter | None:
    """The filter for everything about the same place, or None when the record names none."""
    if checklist.place_field is None or checklist.place_field not in record.fields:
        return None
    return Filter(
        field=checklist.place_field,
        operator=FilterOperator.EQUALS,
        value=record.fields[checklist.place_field],
    )


async def _measure_age(
    record: Record,
    place: Filter | None,
    retriever: Retriever,
    access_labels: frozenset[str],
    *,
    checked_at: datetime,
    limits: AgeLimits,
    deadline: float,
) -> DataAge:
    async def newest(filters: tuple[Filter, ...]) -> datetime | None:
        query = RecordQuery(
            access_labels=access_labels,
            source=record.ref.source,
            kinds=frozenset({record.kind}),
            filters=filters,
            limit=1,
        )
        try:
            async with asyncio.timeout_at(deadline):
                found = (await retriever.search_records(query)).evidence
            if any(item.access_label not in access_labels for item in found):
                logger.warning("Newest record not known error=label not allowed")
                return None
            time = found[0].record.occurred_at if found else None
            # A time too far in the future means that one of the clocks is wrong.
            believed = time is not None and time - checked_at <= limits.clock_difference
        except Exception as error:  # noqa: BLE001
            # Without the age the checks still run, and the report says that it is not known.
            logger.warning("Newest record not known error=%s", type(error).__name__)
            return None
        return time if believed else None

    return DataAge(
        checked_at=checked_at,
        newest_visible=await newest(()),
        newest_in_place=None if place is None else await newest((place,)),
    )


def _warnings(age: DataAge, *, has_place: bool, limits: AgeLimits) -> tuple[str, ...]:
    covered = "This covers only records that this person may see."
    reasons = (
        "It may have been quiet, data may have stopped arriving, or newer records may be hidden"
        " from this person."
    )

    def problem(newest: datetime | None) -> str | None:
        if newest is None:
            return "The time of the newest record is not known"
        if age.checked_at - newest > limits.too_old:
            return f"The newest record is from {newest.isoformat(timespec='seconds')}"
        return None

    if everywhere := problem(age.newest_visible):
        return (f"{everywhere}, for all places. {reasons}", covered)
    if has_place and (here := problem(age.newest_in_place)):
        return (f"{here} for this place, while others did send. {reasons}", covered)
    return (covered,)
