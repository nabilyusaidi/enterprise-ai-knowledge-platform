"""A retriever that searches a list in memory, by the rules in docs/interfaces.md."""

from collections.abc import Callable, Iterable
from datetime import datetime
from decimal import Decimal

from knowledge_platform.core import (
    DocumentQuery,
    FieldList,
    FieldType,
    FieldValue,
    Filter,
    FilterOperator,
    PassageEvidence,
    Record,
    RecordEvidence,
    RecordQuery,
    SearchResults,
    check_filters,
)
from knowledge_platform.core.fields import fits_type


class FakeRetriever:
    def __init__(
        self,
        field_list: FieldList,
        records: Iterable[Record],
        passages: Iterable[PassageEvidence] = (),
    ) -> None:
        self._field_list = field_list
        self._types = {spec.name: spec.type for spec in field_list.specs}
        self._records = tuple(records)
        self._passages = tuple(passages)

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
        found = self._matching(query)
        return SearchResults[RecordEvidence](
            evidence=tuple(RecordEvidence(record=record) for record in found[: query.limit]),
            has_more=len(found) > query.limit,
        )

    async def count_records(self, query: RecordQuery) -> int:
        return len(self._matching(query))

    async def search_documents(self, query: DocumentQuery) -> SearchResults[PassageEvidence]:
        found = [
            item
            for item in self._passages
            if item.access_label in query.access_labels
            and (not query.kinds or item.kind in query.kinds)
            and query.text.lower() in f"{item.title} {item.text}".lower()
        ]
        return SearchResults[PassageEvidence](
            evidence=tuple(found[: query.limit]), has_more=len(found) > query.limit
        )

    def _matching(self, query: RecordQuery) -> list[Record]:
        check_filters(query.filters, self._field_list)
        found = [
            record
            for record in self._records
            if record.access_label in query.access_labels
            and record.ref.source == query.source
            and _in_time_range(record, query)
            and (not query.kinds or record.kind in query.kinds)
            and all(self._matches(record, item) for item in query.filters)
        ]
        # The later of two records with the same time counts as the newer one.
        in_order = found if query.oldest_first else found[::-1]
        dated = [record for record in in_order if record.occurred_at is not None]
        undated = [record for record in in_order if record.occurred_at is None]
        newest_first = not query.oldest_first
        return sorted(dated, key=lambda record: record.occurred_at, reverse=newest_first) + undated

    def _matches(self, record: Record, item: Filter) -> bool:
        field_type = self._types[item.field]
        if item.field not in record.fields:
            return False
        if not _has_type(record.fields[item.field], field_type):
            return False
        found = _comparable(record.fields[item.field], field_type)
        wanted = _comparable(item.value, field_type)
        compare: dict[FilterOperator, Callable[[], bool]] = {
            FilterOperator.EQUALS: lambda: found == wanted,
            FilterOperator.ANY_OF: lambda: found in wanted,  # type: ignore[operator]
            FilterOperator.AT_LEAST: lambda: found >= wanted,  # type: ignore[operator]
            FilterOperator.AT_MOST: lambda: found <= wanted,  # type: ignore[operator]
            FilterOperator.CONTAINS: lambda: wanted in found,  # type: ignore[operator]
        }
        return compare[item.operator]()


def _has_type(value: FieldValue, field_type: FieldType) -> bool:
    if field_type is FieldType.INTEGER:
        # JSON has one type for numbers, so a whole number may be stored as 5.0.
        return fits_type(value, FieldType.NUMBER) and value == int(value)  # type: ignore[call-overload]
    return fits_type(value, field_type)


def _comparable(value: FieldValue, field_type: FieldType) -> object:
    if field_type is FieldType.DATETIME:
        return datetime.fromisoformat(value)  # type: ignore[arg-type]
    if field_type in {FieldType.INTEGER, FieldType.NUMBER}:
        # Numbers are compared as they are written. A float can hide a different exact value.
        return Decimal(repr(value))
    return value


def _in_time_range(record: Record, query: RecordQuery) -> bool:
    if query.occurred_from is None and query.occurred_before is None:
        return True
    if record.occurred_at is None:
        return False
    return (query.occurred_from is None or record.occurred_at >= query.occurred_from) and (
        query.occurred_before is None or record.occurred_at < query.occurred_before
    )
