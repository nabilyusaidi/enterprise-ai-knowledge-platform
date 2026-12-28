"""The field list: which fields a pack's records have, and which can be filtered on."""

import math
import re
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import ip_address
from types import MappingProxyType
from typing import Annotated, Self

from pydantic import Field, Strict, model_validator

from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.items import FieldValue, RequiredText

# PostgreSQL reads time zones of less than 16 hours. Real ones stop at 14.
_ISO_DATETIME = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-](0\d|1[0-5]):[0-5]\d)", re.ASCII
)


type FieldName = Annotated[str, Strict(), Field(pattern=r"^[a-z][a-z0-9_]*$", max_length=63)]


class FieldType(StrEnum):
    TEXT = "text"
    INTEGER = "integer"
    NUMBER = "number"
    BOOLEAN = "boolean"
    DATETIME = "datetime"
    IP = "ip"
    TEXT_LIST = "text_list"


class FieldCheckError(ValueError):
    """Fields that do not match the field list. `problems` maps field name to what is wrong."""

    def __init__(self, problems: Mapping[str, str]) -> None:
        self.problems = MappingProxyType(dict(problems))
        # Undeclared names can come from source data, so repr keeps them on one line.
        super().__init__("; ".join(f"{name!r}: {problem}" for name, problem in problems.items()))


class FieldSpec(ReadOnlyModel):
    name: FieldName
    type: FieldType
    description: RequiredText
    filterable: bool = False


class FieldList(ReadOnlyModel):
    specs: tuple[FieldSpec, ...]

    @model_validator(mode="after")
    def _names_are_unique(self) -> Self:
        counts = Counter(spec.name for spec in self.specs)
        repeated = [name for name, count in counts.items() if count > 1]
        if repeated:
            raise ValueError(f"field names used more than once: {', '.join(repeated)}")
        return self

    @property
    def filterable(self) -> tuple[FieldSpec, ...]:
        return tuple(spec for spec in self.specs if spec.filterable)

    def check(self, fields: Mapping[str, FieldValue]) -> None:
        """Raise FieldCheckError naming every undeclared or wrongly typed field.

        A declared field may be missing: sources often leave fields out.
        """
        types = {spec.name: spec.type for spec in self.specs}
        problems: dict[str, str] = {}
        for name, value in fields.items():
            if name not in types:
                problems[name] = "not in the field list"
            elif not fits_type(value, types[name]):
                problems[name] = f"expected {types[name]}"
        if problems:
            raise FieldCheckError(problems)


def fits_type(value: FieldValue, field_type: FieldType) -> bool:
    return _CHECKS[field_type](value)


def _is_datetime(value: FieldValue) -> bool:
    if not isinstance(value, str) or not _ISO_DATETIME.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value).astimezone(UTC)
    except ValueError, OverflowError:
        return False
    return True


def _is_ip(value: FieldValue) -> bool:
    # One spelling per address, or an exact filter would miss the others.
    # The part after % names a network card on one machine, not an address.
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        return str(ip_address(value)) == value
    except ValueError:
        return False


def _is_number(value: FieldValue) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _is_text_list(value: FieldValue) -> bool:
    return isinstance(value, tuple) and all(isinstance(item, str) for item in value)


# bool is a subclass of int, so numbers are compared by exact type.
_CHECKS: Mapping[FieldType, Callable[[FieldValue], bool]] = MappingProxyType(
    {
        FieldType.TEXT: lambda value: isinstance(value, str),
        FieldType.INTEGER: lambda value: type(value) is int,
        FieldType.NUMBER: _is_number,
        FieldType.BOOLEAN: lambda value: isinstance(value, bool),
        FieldType.DATETIME: _is_datetime,
        FieldType.IP: _is_ip,
        FieldType.TEXT_LIST: _is_text_list,
    }
)
