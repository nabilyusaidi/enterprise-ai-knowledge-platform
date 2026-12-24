import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from knowledge_platform.core import (
    Citation,
    DocumentQuery,
    FieldCheckError,
    FieldList,
    FieldSpec,
    FieldType,
    Filter,
    FilterOperator,
    PassageEvidence,
    Record,
    RecordEvidence,
    RecordQuery,
    RetrievalError,
    Retriever,
    SearchResults,
    SourceRef,
    check_filters,
)

START = datetime(2026, 12, 1, tzinfo=UTC)
FIELDS = FieldList(
    specs=(
        FieldSpec(name="source_ip", type=FieldType.IP, description="Source", filterable=True),
        FieldSpec(name="level", type=FieldType.INTEGER, description="Severity", filterable=True),
        FieldSpec(name="seen", type=FieldType.DATETIME, description="Seen", filterable=True),
        FieldSpec(name="groups", type=FieldType.TEXT_LIST, description="Groups", filterable=True),
        FieldSpec(name="full_log", type=FieldType.TEXT, description="Original line"),
    )
)


def alert(number: int, label: str = "soc", source_ip: str = "203.0.113.7") -> Record:
    return Record(
        ref=SourceRef(source="wazuh", instance="lab", source_id=str(number)),
        kind="alert",
        title=f"Alert {number}",
        occurred_at=START + timedelta(days=number),
        access_label=label,
        fields={
            "source_ip": source_ip,
            "level": number,
            "seen": (START + timedelta(days=number)).isoformat(),
            "groups": ("sshd", f"group-{number}"),
        },
    )


def record_query(**changes: object) -> RecordQuery:
    values: dict[str, object] = {"access_labels": ["soc"], "source": "wazuh", "limit": 10}
    return RecordQuery.model_validate(values | changes)


def equals(field: str, value: object) -> Filter:
    return Filter.model_validate({"field": field, "operator": "equals", "value": value})


def as_comparable(name: str, value: object) -> object:
    if name == "seen" and isinstance(value, str):
        return datetime.fromisoformat(value)
    return value


def matches(record: Record, item: Filter) -> bool:
    if item.field not in record.fields:
        return False
    found = as_comparable(item.field, record.fields[item.field])
    wanted = as_comparable(item.field, item.value)
    compare: dict[FilterOperator, Callable[[], bool]] = {
        FilterOperator.EQUALS: lambda: found == wanted,
        FilterOperator.ANY_OF: lambda: found in wanted,  # type: ignore[operator]
        FilterOperator.AT_LEAST: lambda: found >= wanted,  # type: ignore[operator]
        FilterOperator.AT_MOST: lambda: found <= wanted,  # type: ignore[operator]
        FilterOperator.CONTAINS: lambda: wanted in found,  # type: ignore[operator]
    }
    return compare[item.operator]()


class FakeRetriever:
    def __init__(self, records: list[Record], passages: list[PassageEvidence]) -> None:
        self._records = records
        self._passages = passages

    def _matching(self, query: RecordQuery) -> list[Record]:
        check_filters(query.filters, FIELDS)
        found = [
            record
            for record in self._records
            if record.access_label in query.access_labels
            and record.ref.source == query.source
            and (query.occurred_from is None or record.occurred_at >= query.occurred_from)
            and (query.occurred_before is None or record.occurred_at < query.occurred_before)
            and (not query.kinds or record.kind in query.kinds)
            and all(matches(record, item) for item in query.filters)
        ]
        return sorted(found, key=lambda record: record.occurred_at, reverse=not query.oldest_first)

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


class BrokenRetriever(FakeRetriever):
    async def count_records(self, query: RecordQuery) -> int:
        raise RetrievalError("the database did not answer")


PASSAGE = PassageEvidence(
    ref=SourceRef(source="runbooks", instance="repo", source_id="ssh.md"),
    kind="runbook",
    title="SSH brute force",
    access_label="soc",
    passage=2,
    text="Check for a successful login.",
    score=0.8,
)


def retriever(*records: Record) -> Retriever:
    return FakeRetriever(list(records), [PASSAGE])


def test_every_result_cites_its_source() -> None:
    async def search() -> list[Citation]:
        engine = retriever(alert(1))
        records = await engine.search_records(record_query())
        documents = await engine.search_documents(
            DocumentQuery(access_labels=frozenset({"soc"}), text="brute force", limit=5)
        )
        return [item.citation for item in (*records.evidence, *documents.evidence)]

    assert asyncio.run(search()) == [
        Citation(ref=alert(1).ref, passage=None),
        Citation(ref=PASSAGE.ref, passage=2),
    ]


def test_items_with_another_label_are_never_returned_or_counted() -> None:
    engine = retriever(alert(1), alert(2, label="hr"))

    results = asyncio.run(engine.search_records(record_query()))

    assert [item.record.title for item in results.evidence] == ["Alert 1"]
    assert asyncio.run(engine.count_records(record_query())) == 1


def test_filters_and_time_range_narrow_the_search() -> None:
    engine = retriever(alert(1), alert(2), alert(3), alert(2, source_ip="198.51.100.1"))
    query = record_query(
        filters=[equals("source_ip", "203.0.113.7")],
        occurred_from=START + timedelta(days=2),
        occurred_before=START + timedelta(days=3),
    )

    results = asyncio.run(engine.search_records(query))

    assert [item.record.title for item in results.evidence] == ["Alert 2"]


@pytest.mark.parametrize(
    ("field", "operator", "value", "expected"),
    [
        ("level", "at_least", 2, 2),
        ("level", "at_most", 1, 1),
        ("source_ip", "any_of", ["203.0.113.7", "198.51.100.1"], 3),
        ("groups", "contains", "group-3", 1),
        ("seen", "equals", "2026-12-02T08:00:00+08:00", 1),
    ],
)
def test_each_operator_selects_the_right_records(
    field: str, operator: str, value: object, expected: int
) -> None:
    engine = retriever(alert(1), alert(2), alert(3))
    item = {"field": field, "operator": operator, "value": value}

    assert asyncio.run(engine.count_records(record_query(filters=[item]))) == expected


def test_kinds_narrow_both_searches() -> None:
    engine = retriever(alert(1))
    documents = DocumentQuery(
        access_labels=frozenset({"soc"}), text="ssh", kinds=frozenset({"article"}), limit=5
    )

    assert asyncio.run(engine.count_records(record_query(kinds=["ticket"]))) == 0
    assert asyncio.run(engine.search_documents(documents)).evidence == ()


def test_oldest_first_gives_what_happened_next() -> None:
    engine = retriever(alert(3), alert(1), alert(2))

    results = asyncio.run(engine.search_records(record_query(oldest_first=True, limit=1)))

    assert [item.record.title for item in results.evidence] == ["Alert 1"]


def test_a_cut_list_says_so_and_the_count_ignores_the_limit() -> None:
    engine = retriever(alert(1), alert(2), alert(3))
    query = record_query(limit=2)

    results = asyncio.run(engine.search_records(query))

    assert (len(results.evidence), results.has_more) == (2, True)
    assert asyncio.run(engine.count_records(query)) == 3


def test_a_failed_search_is_an_error() -> None:
    with pytest.raises(RetrievalError):
        asyncio.run(BrokenRetriever([], []).count_records(record_query()))


@pytest.mark.parametrize("labels", [None, [], ["SOC"], [""]])
def test_a_search_needs_valid_access_labels(labels: object) -> None:
    with pytest.raises(ValidationError, match="access_labels"):
        record_query(access_labels=labels)
    with pytest.raises(ValidationError, match="access_labels"):
        DocumentQuery.model_validate({"access_labels": labels, "text": "ssh", "limit": 5})


def test_access_labels_have_no_default() -> None:
    with pytest.raises(ValidationError, match="access_labels"):
        RecordQuery.model_validate({"source": "wazuh", "limit": 5})


@pytest.mark.parametrize("limit", [0, 101, True, "5"])
def test_limit_is_bounded(limit: object) -> None:
    with pytest.raises(ValidationError, match="limit"):
        record_query(limit=limit)


def test_time_range_must_go_forward() -> None:
    with pytest.raises(ValidationError, match="occurred_from"):
        record_query(occurred_from=START, occurred_before=START)


@pytest.mark.parametrize(
    ("field", "operator", "value"),
    [
        ("source_ip", "equals", "203.0.113.7"),
        ("source_ip", "any_of", ["203.0.113.7", "2001:db8::1"]),
        ("level", "equals", 5),
        ("level", "at_least", 10),
        ("seen", "at_most", "2026-12-24T03:00:00Z"),
        ("groups", "contains", "sshd"),
    ],
)
def test_filters_that_fit_the_field_pass(field: str, operator: str, value: object) -> None:
    item = Filter.model_validate({"field": field, "operator": operator, "value": value})

    check_filters((item,), FIELDS)


@pytest.mark.parametrize(
    ("field", "operator", "value"),
    [
        ("unknown", "equals", "x"),
        ("full_log", "equals", "x"),
        ("source_ip", "equals", "not-an-address"),
        ("source_ip", "equals", ["203.0.113.7"]),
        ("source_ip", "any_of", "203.0.113.7"),
        ("source_ip", "any_of", []),
        ("source_ip", "any_of", ["203.0.113.7", "wrong"]),
        ("source_ip", "at_least", "203.0.113.7"),
        ("level", "at_least", "10"),
        ("seen", "at_least", "0001-01-01T00:00:00+08:00"),
        ("seen", "at_least", "2026-12-24T03:00:00+05:99"),
        ("level", "any_of", ["1"]),
        ("level", "contains", 5),
        ("groups", "equals", ["sshd"]),
        ("groups", "contains", 5),
    ],
)
def test_filters_that_do_not_fit_are_reported(field: str, operator: str, value: object) -> None:
    item = Filter.model_validate({"field": field, "operator": operator, "value": value})

    with pytest.raises(FieldCheckError) as caught:
        check_filters((item,), FIELDS)

    assert list(caught.value.problems) == [field]


def test_every_wrong_filter_is_reported_at_once() -> None:
    with pytest.raises(FieldCheckError) as caught:
        check_filters((equals("unknown", 1), equals("level", "high")), FIELDS)

    assert set(caught.value.problems) == {"unknown", "level"}


def test_unknown_operator_is_rejected() -> None:
    assert "like" not in set(FilterOperator)
    with pytest.raises(ValidationError, match="operator"):
        Filter.model_validate({"field": "level", "operator": "like", "value": "x"})
