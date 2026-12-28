"""The two shapes every source is mapped to: records and documents."""

from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Annotated

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BeforeValidator,
    Field,
    PlainSerializer,
    Strict,
    StrictBool,
)

from knowledge_platform.core.base import ReadOnlyModel


def _reject_unstorable(value: str) -> str:
    # PostgreSQL stores neither of these in text or JSONB columns.
    if "\x00" in value:
        raise ValueError("must not contain a NUL character")
    try:
        value.encode()
    except UnicodeEncodeError:
        raise ValueError("must not contain half of a surrogate pair") from None
    return value


def _reject_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("must not be blank")
    return value


def _to_utc(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError as error:
        raise ValueError("is outside the supported range in UTC") from error


def _require_float(value: object) -> object:
    # Strict mode still converts Decimal and very large whole numbers, losing digits.
    if not isinstance(value, float):
        raise ValueError("must be a decimal number")
    return value


def _require_list(value: object) -> object:
    # A set has no fixed order, so the same item could look changed on every run.
    if not isinstance(value, list | tuple):
        raise ValueError("must be a list")
    return value


type Text = Annotated[str, Strict(), AfterValidator(_reject_unstorable)]
type RequiredText = Annotated[Text, AfterValidator(_reject_blank)]
type AccessLabel = Annotated[str, Strict(), Field(pattern=r"^[a-z][a-z0-9_-]*$", max_length=63)]
type UtcDatetime = Annotated[AwareDatetime, Strict(), AfterValidator(_to_utc)]
# Limited to 64 bits: larger numbers do not survive JSON in every reader.
type Integer = Annotated[int, Strict(), Field(ge=-(2**63), le=2**63 - 1)]
type Number = Annotated[float, BeforeValidator(_require_float), Field(allow_inf_nan=False)]
type TextList = Annotated[tuple[Text, ...], BeforeValidator(_require_list)]
type FieldValue = StrictBool | Integer | Number | Text | TextList
type Fields = Annotated[
    Mapping[RequiredText, FieldValue],
    # A frozen model still lets callers edit a dict it holds, so hand out a read-only copy.
    AfterValidator(lambda fields: MappingProxyType(dict(fields))),
    PlainSerializer(dict),
]


class SourceRef(ReadOnlyModel):
    """Identifies an item in the system it came from.

    An id is unique only within the instance that issued it, so the three parts stay together.
    Their lengths are limited, because the database keeps all three in one index entry.
    """

    source: RequiredText = Field(max_length=63)
    instance: RequiredText = Field(max_length=63)
    source_id: RequiredText = Field(max_length=512)


class _Item(ReadOnlyModel):
    ref: SourceRef
    kind: RequiredText
    title: RequiredText
    access_label: AccessLabel


class Record(_Item):
    """A structured item, such as an alert or a ticket. `fields` holds the pack's own fields.

    `occurred_at` is None for an item that did not happen at a moment, such as a machine in an
    asset list. It has no default, so a mapping cannot leave a time out by mistake.
    """

    occurred_at: UtcDatetime | None
    fields: Fields = Field(default_factory=dict, validate_default=True)


class Document(_Item):
    """Free text, such as a runbook. `updated_at` is when the source last changed it."""

    updated_at: UtcDatetime
    text: RequiredText
    metadata: Fields = Field(default_factory=dict, validate_default=True)
