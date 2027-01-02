"""Nested JSON that cannot be changed after it is accepted.

`without_unstorable` also removes the values from a result that cannot be stored.
"""

import json
import math
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, NamedTuple

from pydantic import AfterValidator, BeforeValidator, JsonValue, PlainSerializer

MAX_DEPTH = 32
# Of the list that says where values were left out.
MAX_PLACES = 10
MAX_PLACE_LENGTH = 100
# Python neither writes nor reads a whole number with more digits than this.
_MAX_DIGITS = 4300
_TOO_LONG_NUMBER = 10**_MAX_DIGITS
# A small structure can hold the same list or text many times, and then grow beyond the memory.
_MAX_VALUES = 1_000_000
_MAX_JSON_BYTES = 20_000_000
# Texts are measured in parts, so that their JSON never takes much memory.
_MEASURED_LENGTH = 100_000


def freeze(value: object) -> object:
    """Return a read-only copy: dicts become read-only mappings, and lists become tuples."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: freeze(item) for key, item in value.items()})
    if isinstance(value, list | tuple):
        return tuple(freeze(item) for item in value)
    return value


def thaw(value: object, depth: int = 0) -> object:
    """Return an ordinary copy of read-only JSON, for saving it or checking it again."""
    if depth > MAX_DEPTH:
        raise ValueError(f"must not be nested more than {MAX_DEPTH} levels deep")
    if isinstance(value, Mapping):
        return {key: thaw(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [thaw(item, depth + 1) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        # JSON has no such number, and writing it would silently turn it into null.
        raise ValueError("must not contain NaN or an infinite number")
    return value


type JsonObject = Annotated[
    Mapping[str, JsonValue],
    BeforeValidator(thaw),
    AfterValidator(freeze),
    PlainSerializer(thaw),
]


class Storable(NamedTuple):
    """What is left of a value, and how many values were left out. `places` names the first."""

    value: object
    left_out: int
    places: tuple[str, ...]


def without_unstorable(value: object, name: str) -> Storable:
    """Return a copy that can always be stored as JSON. `name` is how the places start.

    What cannot be stored is left out: a name together with its value, and in a list None takes
    its place, so that the others keep their position. A value with too many parts or
    too much JSON, or one that is left out as a whole, comes back as None.
    """
    cleaner = _Cleaner()
    try:
        cleaned = cleaner.clean(value, _Place(None, name), depth=0, inside=frozenset())
    except _TooManyValuesError:
        return Storable(None, 1, (name,))
    return Storable(
        None if cleaned is _LEFT_OUT else cleaned, cleaner.left_out, tuple(cleaner.places)
    )


def is_storable_text(value: object) -> bool:
    """Whether JSON can hold this text. Half of a surrogate pair is no character."""
    if not isinstance(value, str):
        return False
    try:
        value.encode()
    except UnicodeEncodeError:
        return False
    return True


class _TooManyValuesError(Exception):
    """The structure is too large to copy."""


class _Place(NamedTuple):
    parent: _Place | None
    part: object

    def __str__(self) -> str:
        """Such as `previous.rows[3].subject`. Cut when it is too long."""
        parts: list[str] = []
        place: _Place | None = self
        while place is not None:
            parts.append(_describe(place.part, is_first=place.parent is None))
            place = place.parent
        text = "".join(reversed(parts))
        return text if len(text) <= MAX_PLACE_LENGTH else text[: MAX_PLACE_LENGTH - 3] + "..."


class _Index(NamedTuple):
    number: int


def _describe(part: object, *, is_first: bool) -> str:
    if isinstance(part, _Index):
        return f"[{part.number}]"
    if isinstance(part, str):
        text = part[:MAX_PLACE_LENGTH].encode("utf-8", "backslashreplace").decode()
        return text if is_first else f".{text}"
    return f".<{type(part).__name__}>"


_LEFT_OUT = object()


class _Cleaner:
    def __init__(self) -> None:
        self.left_out = 0
        self.places: list[str] = []
        self._values = 0
        self._size = 0

    def clean(self, value: object, place: _Place, *, depth: int, inside: frozenset[int]) -> object:
        """Copy the value. `inside` has the ids of what holds it, to find one that holds itself."""
        self._count(value)
        is_full = isinstance(value, Mapping | list | tuple) and len(value) > 0
        # What a list or dict on the last level holds would be one level too deep.
        if (is_full and depth >= MAX_DEPTH) or id(value) in inside:
            return self._leave_out(place)
        if isinstance(value, Mapping):
            inside |= {id(value)}
            cleaned = {
                name: self._clean_named(name, item, _Place(place, name), depth + 1, inside)
                for name, item in value.items()
            }
            return {name: item for name, item in cleaned.items() if item is not _LEFT_OUT}
        if isinstance(value, list | tuple):
            inside |= {id(value)}
            items = (
                self.clean(item, _Place(place, _Index(number)), depth=depth + 1, inside=inside)
                for number, item in enumerate(value)
            )
            return [None if item is _LEFT_OUT else item for item in items]
        return value if _is_storable(value) else self._leave_out(place)

    def _clean_named(
        self, name: object, value: object, place: _Place, depth: int, inside: frozenset[int]
    ) -> object:
        self._count(name)
        if not is_storable_text(name):
            return self._leave_out(place)
        return self.clean(value, place, depth=depth, inside=inside)

    def _count(self, part: object) -> None:
        self._values += 1
        self._size += _json_size(part)
        if self._values > _MAX_VALUES or self._size > _MAX_JSON_BYTES:
            raise _TooManyValuesError

    def _leave_out(self, place: _Place) -> object:
        self.left_out += 1
        if len(self.places) < MAX_PLACES:
            self.places.append(str(place))
        return _LEFT_OUT


def _json_size(part: object) -> int:
    """About how many bytes a value or a name takes as it is stored, without what it holds.

    With the comma or colon and the space after it. A letter outside ASCII takes 6 or 12 bytes.
    """
    separator = 2
    if isinstance(part, str):
        # One character more than the limit is enough to be over it.
        text = part[: _MAX_JSON_BYTES + 1]
        starts = range(0, len(text), _MEASURED_LENGTH)
        quotes = 2
        parts = (len(json.dumps(text[start : start + _MEASURED_LENGTH])) for start in starts)
        return sum(size - quotes for size in parts) + quotes + separator
    if isinstance(part, int) and not isinstance(part, bool) and _is_storable(part):
        # Counted from the bits, because writing out a long number is slow.
        return int(part.bit_length() * math.log10(2)) + 1 + (part < 0) + separator
    if isinstance(part, float):
        return len(repr(part)) + separator
    # The brackets of a list or dict, true, false or null.
    return (2 if isinstance(part, Mapping | list | tuple) else 5) + separator


def _is_storable(value: object) -> bool:
    """Whether JSON has this single value. True and False are whole numbers in Python."""
    if isinstance(value, int):
        return -_TOO_LONG_NUMBER < value < _TOO_LONG_NUMBER
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or is_storable_text(value)
