"""The sentences that code writes about a finished investigation.

The same investigation always gives the same sentences, in the order of its checks. No sentence
says more than its check. The words for a search come from the pack.
"""

import re
from datetime import datetime
from itertools import chain, groupby

from knowledge_platform.agent.claims import MAX_CLAIM_TEXT, MAX_SOURCES, Claim
from knowledge_platform.core import (
    CheckResult,
    Citation,
    Evidence,
    Investigation,
    ReadOnlyModel,
    RecordCount,
    RecordQuery,
    SearchOutcome,
    say_range,
    say_time,
)

_LONGEST_QUESTION = 200
_UNSEEN = "no {records} that this person may see"
# Nobody sees these, but `str.isprintable` accepts them.
_BLANK = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0000-\U000e0fff]"
)
_MOST_SPACES = 2


class Sentences(ReadOnlyModel):
    """`offered` is what a model may choose from. `added` is about the checks that failed or are
    incomplete, and is always shown, because a text in an alert can influence a choice."""

    offered: tuple[Claim, ...]
    added: tuple[Claim, ...]


def write_sentences(investigation: Investigation) -> Sentences:
    own = Citation(ref=investigation.record.ref)
    checked_at = investigation.data_age.checked_at
    offered: list[Claim] = []
    added: list[Claim] = []
    for result in investigation.results:
        # The fact of such a result only says that the check failed.
        if result.problem is None:
            sources = (own, *result.sources)
            offered.extend(_claim(result, fact, sources) for fact in result.facts)
        offered.extend(
            _claim(result, text, _sources_of(outcome))
            for outcome in result.searches
            if (text := _say_what_was_found(result, outcome, checked_at)) is not None
        )
        if result.incomplete or result.problem is not None:
            text, sources = _say_what_is_missing(result), _sources_of(*result.searches)
            added.append(_claim(result, text, sources))
    return Sentences(offered=tuple(offered), added=tuple(added))


def _claim(result: CheckResult, text: str, sources: tuple[Citation, ...]) -> Claim:
    """A text is never cut, because half a sentence can say the opposite."""
    shown = _show_hidden(text)
    if not shown.endswith((".", "!", "?")):
        shown = f"{shown}."
    if len(shown) > MAX_CLAIM_TEXT:
        shown = (
            f"A result of this check is too long to show here: {len(shown)} characters, and"
            f" {MAX_CLAIM_TEXT} fit."
        )
    return Claim(text=shown, citations=sources[:MAX_SOURCES], checks=(result.name,))


def _show_hidden(text: str) -> str:
    """Writes out what nobody sees, so that it cannot make one text look like two."""
    return "".join(_show_run(character, sum(1 for _ in run)) for character, run in groupby(text))


def _show_run(character: str, length: int) -> str:
    is_hidden = not character.isprintable() or _BLANK.match(character) is not None
    if not is_hidden and (character != " " or length <= _MOST_SPACES):
        return character * length
    return f"[U+{ord(character):04X}{f' x {length}' if length > 1 else ''}]"


def _sources_of(*outcomes: SearchOutcome) -> tuple[Citation, ...]:
    """What was found, each once."""
    evidence: chain[Evidence] = chain.from_iterable(item.evidence for item in outcomes)
    return tuple(dict.fromkeys(item.citation for item in evidence))


def _question(result: CheckResult) -> str:
    question = result.question
    cut = question if len(question) <= _LONGEST_QUESTION else f"{question[:_LONGEST_QUESTION]}..."
    return f'"{cut}"'


def _say_what_was_found(
    result: CheckResult, outcome: SearchOutcome, checked_at: datetime
) -> str | None:
    """None for a search that did not run in full, because its number would be wrong."""
    search, count = outcome.search, outcome.count
    query = search.query if isinstance(search, RecordCount) else search
    if outcome.incomplete or count is None or not isinstance(query, RecordQuery):
        return None
    start, planned_end = query.occurred_from, query.occurred_before or checked_at
    # Nothing later than the moment of the check can have been searched.
    end = min(planned_end, checked_at)
    # A search leaves out the investigated record. A count cannot.
    if isinstance(search, RecordCount):
        found = f"{_number(count, 'record')}, which can include this one"
        none = _UNSEEN.format(records="records")
    else:
        found = _number(count, "other record")
        none = _UNSEEN.format(records="other records")
    # Without a description, the sentence does not say what was searched for.
    what = outcome.description or f"One search for {_question(result)}"
    # The clock of a source can run ahead of ours.
    is_range = start is None or start < end
    when = say_range(start, end) if is_range else f"from about {say_time(start)}"
    text = f"{what}, {when}: {found if count else none}."
    if end < planned_end:
        text = f"{text} The time until {say_time(planned_end)} was not over yet."
    known = outcome.known_until
    if known is None or (start is not None and known <= start):
        return f"{text} Data of that time may be missing."
    if known < end:
        return f"{text} Data after {say_time(known)} may be missing."
    return text


def _say_what_is_missing(result: CheckResult) -> str:
    searches = result.searches
    failed = sum(search.problem is not None for search in searches)
    has_nothing = failed == len(searches) and not result.facts
    if result.problem is not None or has_nothing:
        return f"The check {_question(result)} failed. Its question is not answered."
    cut_off = sum(search.has_more for search in searches)
    unreadable = sum(search.unreadable for search in searches)
    read = len(_sources_of(*searches))
    parts = (
        f"The check {_question(result)} did not run in full.",
        f"Of its searches, {failed} of {len(searches)} failed." if failed else "",
        f"Of its searches, {cut_off} of {len(searches)} found more than could be read."
        if cut_off
        else "",
        f"{_number(unreadable, 'record')} could not be read." if unreadable else "",
        f"At least {_number(read, 'other record')} {'was' if read == 1 else 'were'} read."
        if read
        else "",
    )
    return " ".join(part for part in parts if part)


def _number(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"
