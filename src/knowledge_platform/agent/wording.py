"""Decides which words of a model may be shown. The rules are in docs/interfaces.md, Explanation.

A statement repeats one fact or a sentence of it, names the values of one record, or gives the
count of one check. What is allowed is listed, because a list of wrong words is never complete.
"""

import re
from functools import cache
from ipaddress import ip_address
from typing import NamedTuple

from knowledge_platform.agent.claims import Claim
from knowledge_platform.core import CheckResult, Citation, Investigation, Record

# None of these may judge, advise or say how something ended. "Is" and "was" are left out, because
# "the account is on the machine" says that a name exists that was only tried.
LINKING_WORDS = ("a", "an", "the", "this", "and", "at", "on", "with", "about", "names", "another")
NOUNS = (
    *("alert", "record", "account", "accounts", "machine", "machines", "address", "addresses"),
    *("command", "commands", "file", "files", "path", "paths", "time"),
)
# These may also come or go in a sentence of a fact.
_FILLING_WORDS = frozenset({"a", "an", "the", "this", "is", "has"})
_ANOTHER_RECORD = {("another", "alert"), ("another", "record")}
_COUNT_WORDS = frozenset({"the", "check", "has", "names"})
_COUNTED = frozenset({"result", "results", "record", "records"})

_NEGATION = re.compile(
    r"\b(?:no|not|non|nonexistent|nor|none|never|nothing|nobody|neither|without|cannot|only"
    r"|except|unless|hardly|rarely)\b|n['’]t\b",
    re.IGNORECASE,
)
# Something in closed quotes, or a word up to the next space or quote.
_TOKEN = re.compile(
    r"""["“”]([^"“”]*)["“”]|`([^`]*)`|(?<!\w)'([^']*)'(?!\w)|(?<!\w)‘([^‘’]*)’(?!\w)"""
    r"""|(\S+?)(?=[\s"“”`]|$)"""
)
_AROUND_WORD = ".,;:()[]"
_PLAIN_WORD = re.compile(r"[A-Za-z]+(?:[-'’][A-Za-z]+)*")
_NUMBER = re.compile(r"[+-]?\d+(?:\.\d+)?", re.ASCII)
_TIME = re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)", re.ASCII)
# Numbers such as a hash or a UUID, which have letters and no words.
_HEXADECIMAL = re.compile(r"[0-9a-fA-F-]+")
_PATH = re.compile(r"(?:/|~/|\.{1,2}/|[A-Za-z]:\\).*")
# A value counts as a command only in a field with this name. By its form, a username could be one.
_COMMAND_FIELD = "command"
_PATH_ENDINGS = frozenset({"path", "file"})
# "The file X" is enough for the field file_path, and "the rule X" for rule_id.
_ENDINGS_LEFT_OUT = frozenset({"path", "id"})

# Two of these, or four words in a row, make a sentence out of a value. This finds the usual ones:
# a short name such as "approved_by_admin" passes, behind the name of its field.
_SENTENCE_WORDS = frozenset(
    {
        *("the", "is", "are", "was", "were", "be", "been", "it", "this", "that", "these", "by"),
        *("has", "have", "we", "you", "they", "and", "to", "of", "for", "not"),
    }
)
_MAX_WORDS_IN_A_ROW = 3
# Each character of a script without capitals, such as Chinese, counts as a word.
_WORD_IN_NAME = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|[^\W\d_a-zA-Z\u3000-\uffff]+|[\u3000-\uffff]")


class _Token(NamedTuple):
    text: str
    is_quoted: bool = False

    @property
    def is_plain(self) -> bool:
        return not self.is_quoted and _PLAIN_WORD.fullmatch(self.text) is not None

    @property
    def word(self) -> str:
        return self.text.casefold()

    @property
    def forms(self) -> frozenset[str]:
        """A full stop or comma of the sentence can stand inside the quotes."""
        return frozenset({self.text, self.text.rstrip(".,")} if self.is_quoted else {self.text})


type _Tokens = tuple[_Token, ...]


class _Fact(NamedTuple):
    whole: _Tokens
    parts: tuple[_Tokens, ...]


class Wording:
    """What the sources of one investigation allow a statement to say."""

    def __init__(self, investigation: Investigation) -> None:
        own = self._own = investigation.record
        found = (record for result in investigation.results for record in result.records)
        self._records = {Citation(ref=item.ref): item for item in (own, *found)}
        self._checks = {result.name: result for result in investigation.results}
        # Facts are read from the investigated record, so only its texts can be in them.
        sentences = tuple(
            value
            for value in own.fields.values()
            if isinstance(value, str) and (len(value.split()) > 1 or _reads_as_sentence(value))
        )
        self._facts = {
            result.name: tuple(
                _Fact(_tokens(fact), _parts_of(fact, own.title))
                for fact in result.facts
                if not any(text in fact or repr(text)[1:-1] in fact for text in sentences)
            )
            for result in investigation.results
        }

    def allows(self, claim: Claim) -> bool:
        """Whether every word is supported. That the sources exist is checked in claims.py."""
        if self.repeats_a_fact(claim):
            return True
        checks = tuple(self._checks[name] for name in claim.checks)
        # "It is in the list" has only words of "it is not in the list".
        if any(_NEGATION.search(fact) for check in checks for fact in check.facts):
            return False
        said = _tokens(claim.text)
        shortened = _without_filling(said)
        return (
            any(
                _is_about_record(said, record, is_own=record == self._own)
                for record in self._records_of(claim)
            )
            or any(_is_count_of(said, check) for check in checks)
            or any(
                _is_same(shortened, part)
                for name in claim.checks
                for fact in self._facts[name]
                for part in fact.parts
            )
        )

    def repeats_a_fact(self, claim: Claim) -> bool:
        """Whether it is one whole fact of a cited check, word for word.

        Only "The" may be added before it, or "The address" when it starts with an address.
        """
        said = _tokens(claim.text)
        forms = (said, _without_start(said))
        return any(
            _is_same(form, fact.whole)
            for name in claim.checks
            for fact in self._facts[name]
            for form in forms
        )

    def without_commands_and_paths(self, claim: Claim) -> Claim:
        """The claim for the check of its values, which would read the marks and numbers in a
        command as a part of the sentence."""
        known = {
            value
            for record in self._records_of(claim)
            for name, value in record.fields.items()
            if isinstance(value, str) and _may_have_spaces(name, value)
        }

        def remove(match: re.Match[str]) -> str:
            is_known = bool(known & _token_of(match).forms) and match.lastindex != _TOKEN.groups
            return " " if is_known else match[0]

        return claim.model_copy(update={"text": _TOKEN.sub(remove, claim.text)})

    def _records_of(self, claim: Claim) -> tuple[Record, ...]:
        cited = (self._records[citation] for citation in claim.citations)
        return (*cited, *(item for name in claim.checks for item in self._checks[name].records))


def _parts_of(fact: str, title: str) -> tuple[_Tokens, ...]:
    """Each sentence of a fact, with the name before the colon that it is about.

    A smaller part can say something else, such as a sentence without its "until last year". The
    words of a title count only inside the whole fact.
    """
    if title in fact:
        return ()
    name, colon, rest = fact.partition(": ")
    return tuple(
        _without_filling(_tokens(f"{name}: {sentence}" if colon else sentence))
        for sentence in (rest if colon else name).split(". ")
    )


def _token_of(match: re.Match[str]) -> _Token:
    if match.lastindex == _TOKEN.groups:
        return _Token(match[0].strip(_AROUND_WORD))
    return _Token(match[match.lastindex or 0], is_quoted=True)


def _tokens(text: str) -> _Tokens:
    tokens = (_token_of(match) for match in _TOKEN.finditer(text))
    return tuple(token for token in tokens if token.text)


def _without_start(said: _Tokens) -> _Tokens:
    words = tuple(token.word for token in said[:2] if not token.is_quoted)
    if words == ("the", "address") and len(said) > len(words) and _is_address(said[2].text):
        return said[2:]
    return said[1:] if words[:1] == ("the",) else said


def _without_filling(tokens: _Tokens) -> _Tokens:
    return tuple(token for token in tokens if token.is_quoted or token.word not in _FILLING_WORDS)


def _is_same(said: _Tokens, wanted: _Tokens) -> bool:
    return len(said) == len(wanted) and all(
        _is_same_token(one, other) for one, other in zip(said, wanted, strict=True)
    )


def _is_same_token(said: _Token, wanted: _Token) -> bool:
    if wanted.is_quoted:
        return said.is_quoted and wanted.text in said.forms
    if wanted.is_plain:
        return said.is_plain and said.word == wanted.word
    return wanted.text in said.forms


def _is_count_of(said: _Tokens, check: CheckResult) -> bool:
    """One number of results, and only when the check has one search that it can belong to."""
    if len(check.searches) != 1 or not check.searches[0].count:
        return False
    *start, count, counted = said if len(said) > 1 else (_Token(""), _Token(""))
    return (
        count.text == str(check.searches[0].count)
        and counted.is_plain
        and counted.word in _COUNTED
        and _Token(check.name, is_quoted=True) in start
        and all(
            token.text == check.name if token.is_quoted else token.word in _COUNT_WORDS
            for token in start
        )
    )


def _is_about_record(said: _Tokens, record: Record, *, is_own: bool) -> bool:
    """Whether it has only values of this record, and no words but the fixed ones and the names of
    its fields. Each value stands directly behind the name of its own field.

    A record that a check found is named as another one, so that its values are not taken for those
    of the investigated record.
    """
    start = tuple(token.word for token in said[:2] if token.is_plain)
    is_of_another = start in _ANOTHER_RECORD
    if is_of_another is is_own or "another" in {token.word for token in said[is_of_another:]}:
        return False
    label: tuple[str, ...] = ()
    current: tuple[str, ...] = ()
    for token in said:
        if _is_value(token, current or label, record):
            # In "the accounts X and Y", the noun counts for both.
            label, current = current or label, ()
        elif not token.is_plain:
            return False
        elif token.word in LINKING_WORDS:
            if not _is_free(current):
                return False
            label, current = label if token.word == "and" and not current else (), ()
        else:
            current = (*current, _singular(token.word))
    return bool(said) and _is_free(current)


def _is_free(words: tuple[str, ...]) -> bool:
    """Whether the words may stand without a value behind them."""
    return not words or (len(words) == 1 and words[0] in _SINGULAR_NOUNS)


def _is_value(token: _Token, label: tuple[str, ...], record: Record) -> bool:
    if any(_TIME.fullmatch(form) for form in token.forms):
        return label in {(), ("time",)} and not token.forms.isdisjoint(_times_of(record))
    for name, field in record.fields.items():
        for value in field if isinstance(field, tuple) else (field,):
            text = str(value)
            if (
                text in token.forms
                and not isinstance(value, bool)
                and not _is_zero(text)
                and _may_be_said(token, name, text)
                and _is_label(label, name, record)
            ):
                return True
    return False


def _may_be_said(token: _Token, field_name: str, value: str) -> bool:
    if _is_address(value) or _NUMBER.fullmatch(value):
        return True
    if not token.is_quoted or _reads_as_sentence(value):
        return False
    return len(value.split()) == 1 or _may_have_spaces(field_name, value)


def _may_have_spaces(field_name: str, value: str) -> bool:
    is_path = _words_of_name(field_name)[-1] in _PATH_ENDINGS and _PATH.fullmatch(value)
    return field_name == _COMMAND_FIELD or bool(is_path)


def _is_label(label: tuple[str, ...], field_name: str, record: Record) -> bool:
    """Whether these words name this field and no other: "acting account" for acting_account, and
    "address" for source_ip when the record has only one address."""
    words = _words_of_name(field_name)
    if label == words:
        return True
    if words[-1] in _ENDINGS_LEFT_OUT and label == words[:-1]:
        return True
    same_ending = [name for name in record.fields if _words_of_name(name)[-1:] == words[-1:]]
    return label == words[-1:] and len(same_ending) == 1


def _times_of(record: Record) -> frozenset[str]:
    if record.occurred_at is None:
        return frozenset()
    written = record.occurred_at.isoformat()
    return frozenset({written, written.replace("+00:00", "Z")})


@cache
def _words_of_name(name: str) -> tuple[str, ...]:
    words = tuple(_singular(word) for word in re.split(r"[\W_]+", name.casefold()) if word)
    return tuple("address" if word == "ip" else word for word in words) or (name,)


def _singular(word: str) -> str:
    if word.endswith("sses"):
        return word.removesuffix("es")
    return word if word.endswith("ss") else word.removesuffix("s")


_SINGULAR_NOUNS = frozenset(_singular(word) for word in NOUNS)


def _is_zero(text: str) -> bool:
    return _NUMBER.fullmatch(text) is not None and float(text) == 0


def _is_address(text: str) -> bool:
    try:
        ip_address(text)
    except ValueError:
        return False
    # The part behind a percent sign is free text.
    return "%" not in text


def _reads_as_sentence(value: str) -> bool:
    """Whether a name, path or command could tell a person something in words."""
    before, comment, after = value.partition(" #")
    if comment and len(_WORD_IN_NAME.findall(after)) > 1:
        return True
    in_a_row = joining = 0
    for item in before.split():
        for part in re.split(r"[/\\]", item):
            words = tuple(word.casefold() for word in _WORD_IN_NAME.findall(part))
            if len(words) > _MAX_WORDS_IN_A_ROW and not _HEXADECIMAL.fullmatch(part):
                return True
            if sum(word in _SENTENCE_WORDS for word in words) > 1:
                return True
        # In any alphabet, and with a hyphen or a comma.
        if re.fullmatch(r"[^\W\d_]+(?:['’-][^\W\d_]+)*", item.strip(",.;:!?'\"()")):
            in_a_row += 1
            joining += item.strip(",.;:!?'\"()").casefold() in _SENTENCE_WORDS
        else:
            in_a_row = joining = 0
        if in_a_row > _MAX_WORDS_IN_A_ROW or joining > 1:
            return True
    return False
