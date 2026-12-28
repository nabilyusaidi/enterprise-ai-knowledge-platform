"""Nested JSON that cannot be changed after it is accepted."""

import math
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated

from pydantic import AfterValidator, BeforeValidator, JsonValue, PlainSerializer

MAX_DEPTH = 32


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
