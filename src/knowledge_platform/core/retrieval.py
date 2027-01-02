"""The retrieval contract: ask for evidence, and get it back with its source."""

from collections.abc import Iterable, Mapping, Set
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Protocol, Self

from pydantic import Field, Strict, model_validator

from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.fields import (
    FieldCheckError,
    FieldList,
    FieldName,
    FieldType,
    fits_type,
)
from knowledge_platform.core.items import (
    AccessLabel,
    FieldValue,
    Record,
    RequiredText,
    SourceRef,
    UtcDatetime,
)

MAX_RESULTS = 100
# A search is built before the database can stop it, so a very large one would hold up the process.
MAX_FILTERS = 20
MAX_KINDS = 50
MAX_FILTER_VALUES = 100
MAX_FILTER_TEXT = 1000

type AccessLabels = Annotated[frozenset[AccessLabel], Field(min_length=1)]
type ShortText = Annotated[RequiredText, Field(max_length=MAX_FILTER_TEXT)]
type Kinds = Annotated[frozenset[ShortText], Field(max_length=MAX_KINDS)]
# SHA-256 of an item as its source sent it, before mapping.
type SourceHash = Annotated[bytes, Strict(), Field(min_length=32, max_length=32)]
type Limit = Annotated[int, Strict(), Field(ge=1, le=MAX_RESULTS)]


class RetrievalError(Exception):
    """The search could not run. An empty result always means that nothing was found."""


class TemporaryRetrievalError(RetrievalError):
    """The search could not run now, for example because of a timeout. It can be tried again."""


class FilterOperator(StrEnum):
    EQUALS = "equals"
    ANY_OF = "any_of"
    AT_LEAST = "at_least"
    AT_MOST = "at_most"
    CONTAINS = "contains"


_ORDERED = frozenset({FieldType.INTEGER, FieldType.NUMBER, FieldType.DATETIME})
_FIELD_TYPES = MappingProxyType(
    {
        FilterOperator.EQUALS: frozenset(FieldType) - {FieldType.TEXT_LIST},
        FilterOperator.ANY_OF: frozenset({FieldType.TEXT, FieldType.IP}),
        FilterOperator.AT_LEAST: _ORDERED,
        FilterOperator.AT_MOST: _ORDERED,
        FilterOperator.CONTAINS: frozenset({FieldType.TEXT_LIST}),
    }
)


class Filter(ReadOnlyModel):
    field: FieldName
    operator: FilterOperator
    value: FieldValue

    @model_validator(mode="after")
    def _is_not_too_large(self) -> Self:
        values = self.value if isinstance(self.value, tuple) else (self.value,)
        if len(values) > MAX_FILTER_VALUES:
            raise ValueError(f"a filter takes at most {MAX_FILTER_VALUES} values")
        if any(isinstance(value, str) and len(value) > MAX_FILTER_TEXT for value in values):
            raise ValueError(f"a text in a filter has at most {MAX_FILTER_TEXT} characters")
        return self


def check_filters(filters: tuple[Filter, ...], field_list: FieldList) -> None:
    """Raise FieldCheckError naming every field whose filter cannot be used."""
    types = {spec.name: spec.type for spec in field_list.filterable}
    problems: dict[str, str] = {}
    for item in filters:
        field_type = types.get(item.field)
        if field_type is None:
            problems[item.field] = "cannot be filtered on"
        elif field_type not in _FIELD_TYPES[item.operator]:
            problems[item.field] = f"{item.operator} does not work on {field_type}"
        elif not _value_fits(item, field_type):
            problems[item.field] = f"{item.operator} expects {field_type}"
    if problems:
        raise FieldCheckError(problems)


def _value_fits(item: Filter, field_type: FieldType) -> bool:
    if item.operator is FilterOperator.ANY_OF:
        values = item.value if isinstance(item.value, tuple) else ()
        return bool(values) and all(fits_type(value, field_type) for value in values)
    if item.operator is FilterOperator.CONTAINS:
        return isinstance(item.value, str)
    return fits_type(item.value, field_type)


class RecordQuery(ReadOnlyModel):
    """An exact search over the records of one source, newest first unless `oldest_first`.

    A record must match every filter. A record without a time never matches a time range, and
    comes last in either order.
    """

    access_labels: AccessLabels
    source: ShortText
    kinds: Kinds = frozenset()
    occurred_from: UtcDatetime | None = None
    occurred_before: UtcDatetime | None = None
    filters: tuple[Filter, ...] = Field(default=(), max_length=MAX_FILTERS)
    oldest_first: bool = False
    limit: Limit

    @model_validator(mode="after")
    def _time_range_goes_forward(self) -> Self:
        if (
            self.occurred_from is not None
            and self.occurred_before is not None
            and self.occurred_from >= self.occurred_before
        ):
            raise ValueError("occurred_from must be earlier than occurred_before")
        return self


class Citation(ReadOnlyModel):
    """Points back to a record.

    `passage` is always None now. Stored actions have it, and older ones can hold a number.
    """

    ref: SourceRef
    passage: int | None = Field(default=None, ge=0)


class RecordEvidence(ReadOnlyModel):
    """`source_hash` is None when the search does not know how the source sent the item.

    It is left out of JSON, so the stored form of a copy does not change.
    """

    record: Record
    source_hash: SourceHash | None = Field(default=None, exclude=True, repr=False)

    @property
    def access_label(self) -> str:
        return self.record.access_label

    @property
    def citation(self) -> Citation:
        return Citation(ref=self.record.ref)


type Evidence = RecordEvidence


class SearchResults[EvidenceT: RecordEvidence](ReadOnlyModel):
    """What was found. `has_more` is true when the limit cut the list short.

    `unreadable` counts the items that belong in this list but could not be read.
    """

    evidence: tuple[EvidenceT, ...]
    has_more: bool
    unreadable: Annotated[int, Strict(), Field(ge=0)] = 0


class Retriever(Protocol):
    """Finds evidence. It never writes answers.

    Every method returns or counts only items whose label is in `access_labels`, raises
    FieldCheckError for a filter that does not fit, and RetrievalError when a search cannot run.
    """

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]: ...

    async def count_records(self, query: RecordQuery) -> int:
        """Count every match, also one that cannot be read. `limit` is ignored."""
        ...


class SavedItem(ReadOnlyModel):
    """An item that was saved earlier, with the hash that it had then."""

    ref: SourceRef
    source_hash: SourceHash


class SourceState(StrEnum):
    """What a source says now about a saved item, to one person.

    `CHANGED` only when it is certain that this is the same item, and that the person may read all
    of it. Every doubt is `NOT_CONFIRMED`: the item is gone, restricted, or perhaps another one.
    """

    UNCHANGED = "unchanged"
    CHANGED = "changed"
    NOT_CONFIRMED = "not_confirmed"


class SourceChecker(Protocol):
    """Asks one source, as one person, whether that person may still read saved items."""

    @property
    def source(self) -> str:
        """The `source` in the `ref` of every item it can be asked about."""
        ...

    @property
    def sources_by_label(self) -> Set[str]:
        """The sources next to this one that nobody can ask, so that the saved label decides.

        Each pack names them in one place. Code that reads saved evidence cannot choose them.
        """
        ...

    async def check_saved(self, items: Iterable[SavedItem]) -> Mapping[SavedItem, SourceState]:
        """Answer for every item, in one request. They have at most 100 different `ref`s.

        Raises RetrievalError when the source refuses, does not answer or leaves something out.
        """
        ...
