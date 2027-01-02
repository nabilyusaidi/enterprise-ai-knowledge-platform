"""The sentences that code writes about a finished investigation.

The same investigation always gives the same sentences, in the order of its checks. No sentence
says more than its check.
"""

from datetime import datetime
from types import MappingProxyType

from knowledge_platform.agent.claims import MAX_CLAIM_TEXT, Claim
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    FieldValue,
    FilterOperator,
    Investigation,
    ReadOnlyModel,
    RecordCount,
    RecordQuery,
    SearchOutcome,
)

# Together with the rest of a sentence, these fit in a claim.
_LONGEST_QUESTION = 200
_LONGEST_FILTERS = 400
_OPERATORS = MappingProxyType(
    {
        FilterOperator.EQUALS: "",
        FilterOperator.ANY_OF: "",
        FilterOperator.AT_LEAST: "at least ",
        FilterOperator.AT_MOST: "at most ",
        FilterOperator.CONTAINS: "that contains ",
    }
)


class Sentences(ReadOnlyModel):
    """`offered` is what a model may choose from. `added` is about the checks that failed or are
    incomplete, and is always shown, because a text in an alert can influence a choice."""

    offered: tuple[Claim, ...]
    added: tuple[Claim, ...]


def write_sentences(investigation: Investigation) -> Sentences:
    checked_at = investigation.data_age.checked_at
    offered: list[Claim] = []
    added: list[Claim] = []
    for result in investigation.results:
        if result.incomplete:
            added.append(_claim(result, _say_what_is_missing(result)))
        elif ran_in_full(result):
            offered.extend(_claim(result, _say_fact(result, fact)) for fact in result.facts)
            # With several searches, a person could not see which one a number belongs to.
            if len(result.searches) == 1 and (
                text := _say_what_was_found(result, result.searches[0], checked_at)
            ):
                offered.append(_claim(result, text))
    return Sentences(offered=tuple(offered), added=tuple(added))


def ran_in_full(result: CheckResult) -> bool:
    return result.status is not CheckStatus.DID_NOT_APPLY and not result.incomplete


def write_time(time: datetime) -> str:
    return time.isoformat().replace("+00:00", "Z")


def _claim(result: CheckResult, text: str) -> Claim:
    return Claim(text=text, checks=(result.name,))


def _title(result: CheckResult) -> str:
    """The name of the check stands in for a question that is too long."""
    return f'"{result.question if len(result.question) <= _LONGEST_QUESTION else result.name}"'


def _say_fact(result: CheckResult, fact: str) -> str:
    """A fact is never cut, because half a sentence can say the opposite.

    A line break or hidden character is written out, so that a text in it cannot look like another
    sentence.
    """
    shown = fact if fact.isprintable() else repr(fact)
    if len(shown) <= MAX_CLAIM_TEXT:
        return shown
    return (
        f"The check {_title(result)} has a fact of {len(fact)} characters, which is too long to"
        " show here."
    )


def _say_what_was_found(
    result: CheckResult, outcome: SearchOutcome, checked_at: datetime
) -> str | None:
    search = outcome.search
    query = search.query if isinstance(search, RecordCount) else search
    if not isinstance(query, RecordQuery) or outcome.count is None:
        return None
    start, end = query.occurred_from, query.occurred_before or checked_at
    # A search leaves out the investigated record. A count cannot.
    others = "" if isinstance(search, RecordCount) else " other than the investigated one"
    since = f"from {write_time(start)} " if start else ""
    found = (
        f"The search for {_title(result)} looked in {query.source} for records{others}"
        f"{_say_filters(query)}, {since}until {write_time(end)}."
        f" It found {outcome.count or 'none'}."
    )
    known = outcome.known_until
    if known is None or (start is not None and known <= start):
        return f"{found} It is not known whether all data of that time has arrived."
    if known < end:
        return f"{found} It is not known whether all data after {write_time(known)} has arrived."
    return found


def _say_filters(query: RecordQuery) -> str:
    """Without them, "none" would say more than the search covers."""
    kinds = (f"kind {_say_value(tuple(sorted(query.kinds)))}",) if query.kinds else ()
    filters = (
        *kinds,
        *(
            f"{item.field} {_OPERATORS[item.operator]}{_say_value(item.value)}"
            for item in query.filters
        ),
    )
    if not filters:
        return ""
    text = f" with {', '.join(filters)}"
    if len(text) <= _LONGEST_FILTERS:
        return text
    return f" that fit {len(filters)} filters, which are too long to show here"


def _say_value(value: FieldValue) -> str:
    """Quoted, because other people chose some of these values."""
    return " or ".join(map(repr, value)) if isinstance(value, tuple) else repr(value)


def _say_what_is_missing(result: CheckResult) -> str:
    searches = result.searches
    failed = sum(search.problem is not None for search in searches)
    if failed == len(searches):
        return f"The check {_title(result)} failed. Its question is not answered."
    cut_off = sum(search.has_more for search in searches)
    unreadable = sum(search.unreadable for search in searches)
    parts = (
        f"Failed searches: {failed} of {len(searches)}." if failed else "",
        f"Searches with more results than were read: {cut_off} of {len(searches)}."
        if cut_off
        else "",
        f"Records that could not be read: {unreadable}." if unreadable else "",
    )
    missing = " ".join(part for part in parts if part)
    return f"The check {_title(result)} is not complete, so there can be more. {missing}"
