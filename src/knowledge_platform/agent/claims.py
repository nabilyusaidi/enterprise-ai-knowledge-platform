"""Removes what a model wrote without support. The rules are in docs/architecture.md, Citations.

Everything here is outside text: the model wrote the claims, and other people wrote what is in the
records. Nothing in either can change a check or the verdict.
"""

import re
from collections.abc import Iterable
from datetime import datetime
from typing import Annotated
from unicodedata import category

from pydantic import FailFast, Field

from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    Citation,
    FieldValue,
    Investigation,
    ReadOnlyModel,
    Record,
    RecordCount,
    RecordQuery,
    RequiredText,
)

MAX_CLAIMS = 50
MAX_SOURCES = 20
MAX_CLAIM_TEXT = 1000
MAX_CHECK_NAME = 200


def _word_set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# A quote without an end runs to the end of the text, so it is checked and not skipped.
_QUOTED = re.compile(
    r"""`([^`]*)(?:`|$)|["“”]([^"“”]*)(?:["“”]|$)|‘([^’]*)(?:’|$)|(?<!\w)'([^']+)'(?!\w)"""
)
# A text as Python quotes it, which is how a fact shows a text of another alert. Without an end it
# runs to the end of the fact.
_LITERAL = re.compile(r"""(?<!\w)(?:'((?:[^'\\]|\\.?)*+)'?|"((?:[^"\\]|\\.?)*+)"?)""", re.DOTALL)
# A straight single quote can also be an apostrophe, so it is a quote only before a word.
_LEFTOVER_QUOTE = re.compile(r"(?<!\w)'")
# Directly before a number these could be a minus sign, or dots for digits that were left out.
_DASH_BEFORE_NUMBER = r"""[–—…](?=[\s(\[{"'`“”‘]*\.?\d)"""
# The evidence can hold a mark by itself, such as the dash of a list. It is then a known word, so
# any mark before a number is refused here, except the punctuation of a sentence.
_LONE_MARK_BEFORE_NUMBER = r"""[^\w\s.,;:!?()\[\]{}"'`“”‘’](?=[\s(\[{"'`“”‘]+\.?\d)"""
_DASHED_NUMBER = re.compile(f"{_DASH_BEFORE_NUMBER}|{_LONE_MARK_BEFORE_NUMBER}")
_DASHES = re.compile(f"(?!{_DASH_BEFORE_NUMBER})[–—…]")
# A name at the start of a sentence, or written as a name: "Tomas's" for the account tomas.
_CAPITAL_POSSESSIVE = re.compile(r"(?<!\S)([A-Z][A-Za-z]*)(?=['’]s(?!\w))")
# Nothing that could belong to a value is cut off, such as a minus sign or a percent sign.
_OPENING, _CLOSING = "([{", ".,;:!?)]}\"'`”’"
# Control and format characters, and the line and paragraph separators of Unicode.
_REFUSED_CHARACTERS = frozenset({"Cc", "Cf", "Zl", "Zp"})
_OPENING_QUOTES = "\"'`“‘"
# English letters, with single hyphens or apostrophes between them. Anything else is a value, so a
# number in another script or a letter that only looks like an English one is checked too.
_PLAIN_WORD = re.compile(r"[A-Za-z]+(?:[-'’][A-Za-z]+)*")
# A count must be written in digits, because that is how the evidence holds it.
_CARDINALS = _word_set(
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen"
    " sixteen seventeen eighteen nineteen twenty thirty forty fifty sixty seventy eighty ninety"
    " hundred thousand million billion trillion dozen"
)
_ORDINALS = _word_set(
    "third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth thirteenth fourteenth"
    " fifteenth sixteenth seventeenth eighteenth nineteenth twentieth thirtieth fortieth fiftieth"
    " sixtieth seventieth eightieth ninetieth hundredth thousandth millionth billionth trillionth"
    " zeroth"
)
_NUMBER_WORDS = (
    _CARDINALS
    | _ORDINALS
    | {f"{word}{ending}" for word in _CARDINALS for ending in ("fold", "s")}
    # Without "seconds", which is a unit of time.
    | {f"{word}s" for word in _ORDINALS}
    | _word_set(
        "first firstly second secondly thirdly nil nought zeroes sixes twenties thirties forties"
        " fifties sixties seventies eighties nineties half halves quarter quarters couple"
        " couples pair pairs trio single"
        " double doubled doubly treble triple tripled triply quadruple quadrupled"
        " quintuple once twice thrice"
    )
)
# Attackers try names like these. Without this list, one such alert would remove most claims.
_ORDINARY_WORDS = _word_set(
    "a an and any are as at be but by for from had has have in into is it its no not of on or so"
    " than that the their them then there these they this to was were when which who with"
    " account address after alert attempt before check command file group log machine name rule"
    " server service source system time user did failed login sign"
)


class Claim(ReadOnlyModel):
    """One statement of a model, with the evidence and the checks it says it comes from."""

    text: Annotated[RequiredText, Field(max_length=MAX_CLAIM_TEXT)]
    citations: Annotated[tuple[Citation, ...], Field(max_length=MAX_SOURCES), FailFast()] = ()
    checks: Annotated[
        tuple[Annotated[str, Field(max_length=MAX_CHECK_NAME)], ...],
        Field(max_length=MAX_SOURCES),
        FailFast(),
    ] = ()


class Explanation(ReadOnlyModel):
    """The answer of a model, before it is checked. It has no place for a verdict."""

    claims: Annotated[tuple[Claim, ...], Field(max_length=MAX_CLAIMS), FailFast()]


class CheckedExplanation(ReadOnlyModel):
    """The claims that may be shown, and how many were removed."""

    claims: tuple[Claim, ...]
    removed: Annotated[int, Field(ge=0)]


def remove_unsupported_claims(
    explanation: Explanation, investigation: Investigation
) -> CheckedExplanation:
    """Keep a claim only when its sources exist and hold every value in its text.

    Names must be in quotes to be found for certain. Without quotes, a wrong name is found only
    when this investigation holds it somewhere. Whether the evidence supports the meaning of a
    claim is not checked.
    """
    support = _Support(investigation)
    claims = tuple(claim for claim in explanation.claims if support.holds(claim))
    return CheckedExplanation(claims=claims, removed=len(explanation.claims) - len(claims))


class _Support:
    """What one investigation can prove."""

    def __init__(self, investigation: Investigation) -> None:
        own = investigation.record
        records = (own, *(item for result in investigation.results for item in result.records))
        # Facts can hold texts of the investigated record as they are. Those of other records are
        # always quoted in them.
        texts = {own.title, *_texts(own.fields.values())}
        phrases = tuple(
            sorted(
                (text for text in texts if text.strip() and _words_of_source(text) != (text,)),
                key=len,
                reverse=True,
            )
        )
        shown = frozenset(
            repr(text)[1:-1] for record in records for text in _texts(record.fields.values())
        )
        self._by_citation: dict[Citation, frozenset[str]] = {
            item.citation: _values_of_record(item.record)
            for result in investigation.results
            for search in result.searches
            for item in search.evidence
        } | {Citation(ref=own.ref): _values_of_record(own)}
        self._checks = frozenset(result.name for result in investigation.results)
        self._by_full_check = {
            result.name: _values_of_check(result, phrases, shown)
            for result in investigation.results
            if result.status is not CheckStatus.DID_NOT_APPLY and not result.incomplete
        }
        names = {
            value.strip().casefold()
            for record in records
            for value in _texts(record.fields.values())
            if len(value.split()) == 1
        }
        self._names = frozenset(
            value.strip() for record in records for value in _texts(record.fields.values())
        )
        self._suspect_words = _NUMBER_WORDS | (names - _ORDINARY_WORDS)

    def holds(self, claim: Claim) -> bool:
        citations, checks = frozenset(claim.citations), frozenset(claim.checks)
        if not citations <= self._by_citation.keys() or not checks <= self._checks:
            return False
        if not citations and not checks:
            return False
        # Only an alert can carry a claim next to a check that is not full.
        if not citations and not checks <= self._by_full_check.keys():
            return False
        # A check that is not full lends no values, also next to an alert.
        values = frozenset[str]().union(
            *(self._by_citation[citation] for citation in citations),
            *(self._by_full_check.get(name, frozenset()) for name in checks),
        )
        return self._has_only(claim.text, values)

    def _has_only(self, text: str, values: frozenset[str]) -> bool:
        # A line break could start a line that looks like the verdict of the report. A hidden
        # character would make a name look right and compare as another one.
        if any(category(item) in _REFUSED_CHARACTERS for item in text):
            return False
        if _DASHED_NUMBER.search(text):
            return False
        quoted = ("".join(match.groups(default="")) for match in _QUOTED.finditer(text))
        # A full stop or comma of the sentence can stand inside the quotes.
        if not all(item in values or item.rstrip(".,") in values for item in quoted):
            return False
        rest = _QUOTED.sub(" ", text)
        if _LEFTOVER_QUOTE.search(rest):
            return False
        rest = _CAPITAL_POSSESSIVE.sub(lambda found: self._as_stored(found[1], values), rest)
        return all(self._is_known(word, values) for word in _words(rest))

    def _as_stored(self, name: str, values: frozenset[str]) -> str:
        """The name without its capital, when only that form is a name in this investigation."""
        stored = name[0].lower() + name[1:]
        is_certain = (
            stored in values
            and stored in self._names
            and name not in self._names
            and stored not in _NUMBER_WORDS
        )
        return stored if is_certain else name

    def _is_known(self, word: str, values: frozenset[str]) -> bool:
        if word in values:
            return True
        if _PLAIN_WORD.fullmatch(word) is None:
            return False
        parts = {word.casefold(), *re.split("[-'’]", word.casefold())}
        return parts.isdisjoint(self._suspect_words)


def _values_of_record(record: Record) -> frozenset[str]:
    """Only whole values. Someone else chose a part of a text, such as a number in a username."""
    ref = record.ref
    whole = (record.title, record.kind, ref.source, ref.instance, ref.source_id)
    numbers = (
        str(value)
        for value in record.fields.values()
        if isinstance(value, int | float) and not isinstance(value, bool)
    )
    return frozenset(
        {*whole, *_times(record.occurred_at), *numbers, *_texts(record.fields.values())}
    )


def _values_of_check(
    result: CheckResult, phrases: tuple[str, ...], shown: frozenset[str]
) -> frozenset[str]:
    """What a full check found. Numbers in its question or filters are left out: they are not
    results, and a wrong count could match them."""
    found = (_values_of_record(record) for record in result.records)
    counts = (str(search.count) for search in result.searches if search.count is not None)
    queries = tuple(
        query
        for query in (
            search.search.query if isinstance(search.search, RecordCount) else search.search
            for search in result.searches
        )
        if isinstance(query, RecordQuery)
    )
    filters = (
        text
        for text in _texts(item.value for query in queries for item in query.filters)
        if not text.isnumeric()
    )
    ranges = _times(
        result.known_until,
        *(time for query in queries for time in (query.occurred_from, query.occurred_before)),
    )
    facts = (value for fact in result.facts for value in _values_of_fact(fact, phrases, shown))
    quoted = (phrase for phrase in phrases if any(phrase in fact for fact in result.facts))
    return frozenset({result.name, *counts, *filters, *ranges, *facts, *quoted}).union(*found)


def _values_of_fact(fact: str, phrases: tuple[str, ...], shown: frozenset[str]) -> frozenset[str]:
    """The words of our sentence, and each quoted text that is one word or a whole value of an
    alert. `shown` holds those values as Python quotes them.

    A text of the record can hold a quote mark or stand inside a quoted text. So only what is left
    both with and without these texts counts.
    """
    without_phrases = _without(fact, phrases)
    words = frozenset(_words_of_source(_without(_LITERAL.sub(" ", fact), phrases)))
    quoted = _quoted_values(fact, shown) & _quoted_values(without_phrases, shown)
    return words & frozenset(_words_of_source(_LITERAL.sub(" ", without_phrases))) | quoted


def _quoted_values(fact: str, shown: frozenset[str]) -> frozenset[str]:
    texts = (found[1] or found[2] or "" for found in _LITERAL.finditer(fact))
    return frozenset(text for text in texts if text in shown or _is_whole_word(text, shown))


def _is_whole_word(text: str, shown: frozenset[str]) -> bool:
    """False for the start of a longer value, because a fact can hold a text that was cut off."""
    is_word = _words_of_source(text) == (text,)
    return is_word and not any(value.startswith(text) for value in shown)


def _without(fact: str, phrases: tuple[str, ...]) -> str:
    """Our sentence without the texts of the record that would fall apart into several words, or
    lose a mark. They are in it as they are, or as Python quotes them."""
    for phrase in phrases:
        fact = fact.replace(phrase, " ").replace(repr(phrase)[1:-1], " ")
    return fact


def _words_of_source(text: str) -> tuple[str, ...]:
    return _words(text, opening=_OPENING + _OPENING_QUOTES)


def _words(text: str, *, opening: str = _OPENING) -> tuple[str, ...]:
    stripped = (
        word.lstrip(opening).rstrip(_CLOSING).removesuffix("'s").removesuffix("’s")
        for word in _DASHES.sub(" ", text).split()
    )
    return tuple(word for word in stripped if word)


def _texts(values: Iterable[FieldValue]) -> tuple[str, ...]:
    return tuple(
        text
        for value in values
        for text in (value if isinstance(value, tuple) else (value,))
        if isinstance(text, str)
    )


def _times(*times: datetime | None) -> tuple[str, ...]:
    """Both ways our own code writes a time: in Python, and as JSON."""
    written = (time.isoformat() for time in times if time is not None)
    return tuple(form for text in written for form in (text, text.replace("+00:00", "Z")))
