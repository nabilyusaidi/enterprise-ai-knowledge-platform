"""Finds and counts records by exact filters, following the rules in docs/interfaces.md.

Each search takes its own connection from the engine and sends one statement. The engine stops a
statement at its time limit, and waiting for a connection has a limit too.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import MappingProxyType

import psycopg
from pydantic import ValidationError
from sqlalchemy import (
    ARRAY,
    ColumnElement,
    DateTime,
    Row,
    Text,
    and_,
    any_,
    case,
    cast,
    func,
    literal,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as NoFreeConnectionError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from knowledge_platform.core import (
    FieldList,
    FieldType,
    FieldValue,
    Filter,
    FilterOperator,
    RecordEvidence,
    RecordQuery,
    RetrievalError,
    SearchResults,
    check_filters,
)
from knowledge_platform.storage.content import fields_to_json
from knowledge_platform.storage.records import record_from_row, records

logger = logging.getLogger(__name__)

# The server and the network keep the other limits. This one also ends a search when the server is
# still connected but silent. Closing that connection can take 10 seconds more.
SEARCH_TIMEOUT_SECONDS = 60

_TIME = DateTime(timezone=True)
_EARLIEST = datetime.min.replace(tzinfo=UTC)
_LATEST = datetime.max.replace(tzinfo=UTC)
# The form that a field of type datetime has. PostgreSQL alone would also accept "tomorrow".
_DATETIME_FORM = (
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](\.[0-9]{1,6})?"
    r"(Z|[+-][0-9]{2}:[0-5][0-9])$"
)
_IS_WHOLE = "$ ? (@.floor() == @)"


async def search_records(
    engine: AsyncEngine, query: RecordQuery, field_list: FieldList
) -> SearchResults[RecordEvidence]:
    """Return the matching records. `field_list` is the one of the source in the query.

    Raises FieldCheckError for a filter that does not fit, and RetrievalError when the search
    cannot run.
    """
    # One more than the limit tells whether there are more.
    statement = (
        select(records)
        .where(*_conditions(query, field_list))
        .order_by(*_order(query))
        .limit(query.limit + 1)
    )

    async def run(connection: AsyncConnection) -> tuple[RecordEvidence, ...]:
        rows = await connection.execute(statement)
        return tuple(_to_evidence(row) for row in rows)

    found = await _run(engine, query.source, run)
    return SearchResults[RecordEvidence](
        evidence=found[: query.limit], has_more=len(found) > query.limit
    )


async def count_records(engine: AsyncEngine, query: RecordQuery, field_list: FieldList) -> int:
    """Count every match and ignore the limit. Raises the same errors as `search_records`."""
    statement = select(func.count()).where(*_conditions(query, field_list)).select_from(records)

    async def run(connection: AsyncConnection) -> int:
        return (await connection.execute(statement)).scalar_one()

    return await _run(engine, query.source, run)


def _to_evidence(row: Row) -> RecordEvidence:
    try:
        return RecordEvidence(record=record_from_row(row))
    except ValidationError as error:
        # The id and the columns are enough to find the row. Its values can hold secrets.
        columns = sorted({str(problem["loc"][0]) for problem in error.errors() if problem["loc"]})
        logger.error("Stored record is damaged id=%s columns=%s", row.id, columns)  # noqa: TRY400
        raise


async def _run[T](
    engine: AsyncEngine, source: str, search: Callable[[AsyncConnection], Awaitable[T]]
) -> T:
    try:
        async with (
            asyncio.timeout(SEARCH_TIMEOUT_SECONDS),
            engine.execution_options(postgresql_readonly=True).connect() as connection,
        ):
            found = await search(connection)
            # Closing the connection would do this too, but there the time limit does not count.
            await connection.rollback()
            return found
    # A stored row that is not a possible record fails the search too. Leaving it out would make
    # the answer look complete. ValueError and RecursionError come from JSON that Python cannot
    # read, and from such a row. A mistake in our own code is not caught.
    except (
        DBAPIError,
        NoFreeConnectionError,
        psycopg.Error,
        OSError,
        ValueError,
        RecursionError,
    ) as error:
        _log(error, source)
    # Raised out here, so that the error does not carry the database error along.
    raise RetrievalError("the record search could not run")


def _log(error: Exception, source: str) -> None:
    cause = error.orig if isinstance(error, DBAPIError) else error
    logger.error(
        "Record search failed source=%r error=%s sqlstate=%s",
        source,
        type(cause).__name__,
        getattr(cause, "sqlstate", None),
    )


def _conditions(query: RecordQuery, field_list: FieldList) -> list[ColumnElement[bool]]:
    check_filters(query.filters, field_list)
    types = {spec.name: spec.type for spec in field_list.filterable}
    conditions = [
        records.c.source == query.source,
        _is_one_of(records.c.access_label, query.access_labels),
    ]
    if query.kinds:
        conditions.append(_is_one_of(records.c.kind, query.kinds))
    if query.occurred_from is not None:
        conditions.append(records.c.occurred_at >= query.occurred_from)
    if query.occurred_before is not None:
        conditions.append(records.c.occurred_at < query.occurred_before)
    return conditions + [_matches(item, types[item.field]) for item in query.filters]


def _order(query: RecordQuery) -> tuple[ColumnElement[object], ColumnElement[object]]:
    """The id puts records with the same time in a fixed order."""
    time, row_id = records.c.occurred_at, records.c.id
    if not query.oldest_first:
        return time.desc().nulls_last(), row_id.desc()
    if query.occurred_from is not None or query.occurred_before is not None:
        # A time range leaves out empty times, so where they go does not matter. This is the
        # index on source and time read backwards. With "nulls last" it could not be used.
        return time.asc().nulls_first(), row_id.asc()
    return time.asc().nulls_last(), row_id.asc()


def _matches(item: Filter, field_type: FieldType) -> ColumnElement[bool]:
    if item.operator is FilterOperator.ANY_OF:
        return or_(*(_has(item.field, value) for value in dict.fromkeys(item.value)))
    if item.operator is FilterOperator.CONTAINS:
        return _has(item.field, (item.value,))
    if field_type is FieldType.DATETIME:
        wanted = literal(datetime.fromisoformat(item.value).astimezone(UTC), _TIME)
        found = _as_time(item.field)
        return and_(found.between(_EARLIEST, _LATEST), _COMPARE[item.operator](found, wanted))
    if item.operator is FilterOperator.EQUALS:
        return _has(item.field, item.value)
    # JSON numbers compare by value, whole or decimal. Without the type check, true and lists
    # would count as larger than any number.
    found = _field(item.field)
    is_right_type = [func.jsonb_typeof(found) == "number"]
    if field_type is FieldType.INTEGER:
        is_right_type.append(func.jsonb_path_exists(found, cast(_IS_WHOLE, JSONPATH)))
    return and_(
        *is_right_type,
        _COMPARE[item.operator](found, _field(item.field, _json(item.field, item.value))),
    )


_COMPARE = MappingProxyType(
    {
        FilterOperator.EQUALS: lambda found, wanted: found == wanted,
        FilterOperator.AT_LEAST: lambda found, wanted: found >= wanted,
        FilterOperator.AT_MOST: lambda found, wanted: found <= wanted,
    }
)


def _has(name: str, value: FieldValue) -> ColumnElement[bool]:
    """The field has this value, or its list has all of these. The shared index covers this."""
    return records.c.fields.op("@>", is_comparison=True)(_json(name, value))


def _json(name: str, value: FieldValue) -> ColumnElement[object]:
    # Written the same way as stored fields, so numbers are the same on both sides.
    return cast(literal(fields_to_json({name: value}), Text), JSONB)


def _field(name: str, fields: ColumnElement[object] = records.c.fields) -> ColumnElement[object]:
    return fields.op("->", return_type=JSONB())(literal(name, Text))


def _as_time(name: str) -> ColumnElement[datetime]:
    """The moment in a datetime field, or NULL when the stored value is not one."""
    found = records.c.fields.op("->>", return_type=Text())(literal(name, Text))
    # CASE makes sure that only a valid text is read as a time. An invalid one stops the search.
    is_time = and_(
        found.regexp_match(_DATETIME_FORM), func.pg_input_is_valid(found, "timestamptz")
    )
    return case((is_time, cast(found, _TIME)))


def _is_one_of(column: ColumnElement[str], values: frozenset[str]) -> ColumnElement[bool]:
    return column == any_(literal(sorted(values), ARRAY(Text)))
