import traceback
from collections.abc import AsyncIterator

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.storage import (
    DatabaseSettings,
    create_database_engine,
    describe_database_error,
)

pytestmark = pytest.mark.anyio


async def test_the_app_account_can_connect_and_use_vectors(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        account = await connection.scalar(text("SELECT current_user"))
        distance = await connection.scalar(text("SELECT '[1,0]'::vector <-> '[1,2]'::vector"))

    assert account == "knowledge_app"
    assert distance == 2


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE mine (id int)",
        "CREATE TEMPORARY TABLE mine (id int)",
        "CREATE SCHEMA mine",
        "ALTER TABLE owned_by_owner ADD COLUMN extra int",
        "DROP TABLE owned_by_owner",
        "TRUNCATE owned_by_owner",
        # A new table gives the app account nothing until its migration says so.
        "SELECT * FROM owned_by_owner",
        "UPDATE alembic_version SET version_num = '0000'",
    ],
)
async def test_the_app_account_cannot_change_tables(
    owner_engine: AsyncEngine, app_engine: AsyncEngine, statement: str
) -> None:
    async with owner_engine.begin() as connection:
        await connection.execute(text("CREATE TABLE owned_by_owner (id int)"))
    try:
        async with app_engine.connect() as connection:
            with pytest.raises(ProgrammingError) as caught:
                await connection.execute(text(statement))
    finally:
        async with owner_engine.begin() as connection:
            await connection.execute(text("DROP TABLE owned_by_owner"))

    assert type(caught.value.orig).__name__ == "InsufficientPrivilege"


async def test_no_account_is_an_administrator(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT rolname, rolsuper OR rolcreaterole OR rolreplication OR rolbypassrls"
                " FROM pg_roles WHERE rolname LIKE 'knowledge%' ORDER BY rolname"
            )
        )

        assert rows.all() == [("knowledge_app", False), ("knowledge_owner", False)]


async def test_other_accounts_have_no_rights(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        rights = await connection.execute(
            text(
                "SELECT has_database_privilege('public', current_database(), 'CONNECT'),"
                " has_database_privilege('public', current_database(), 'TEMPORARY'),"
                " has_database_privilege('public', 'postgres', 'CONNECT'),"
                " has_database_privilege('public', 'postgres', 'TEMPORARY'),"
                " has_database_privilege('public', 'template1', 'CONNECT'),"
                " has_database_privilege('public', 'template1', 'TEMPORARY'),"
                " has_schema_privilege('public', 'public', 'USAGE'),"
                " has_schema_privilege('public', 'public', 'CREATE')"
            )
        )

        assert set(rights.one()) == {False}


async def test_stops_a_slow_query(app_settings: DatabaseSettings) -> None:
    engine = create_database_engine(
        app_settings.model_copy(update={"statement_timeout_seconds": 1})
    )
    try:
        async with engine.connect() as connection:
            with pytest.raises(OperationalError) as caught:
                await connection.execute(text("SELECT pg_sleep(20)"))
    finally:
        await engine.dispose()

    assert type(caught.value.orig).__name__ == "QueryCanceled"


async def test_does_not_wait_for_ever_for_a_free_connection(
    app_settings: DatabaseSettings,
) -> None:
    engine = create_database_engine(
        app_settings.model_copy(update={"pool_size": 1, "pool_timeout_seconds": 1})
    )
    try:
        async with engine.connect():
            with pytest.raises(PoolTimeoutError):
                await engine.connect()
    finally:
        await engine.dispose()


async def test_an_error_does_not_show_the_values_of_the_query(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(DBAPIError) as caught:
            await connection.execute(
                text("SELECT :value FROM missing_table"), {"value": "secret-value"}
            )

    assert "secret-value" not in str(caught.value)


@pytest.fixture
async def table_with_rules(owner_engine: AsyncEngine) -> AsyncIterator[None]:
    async with owner_engine.begin() as connection:
        await connection.execute(text("CREATE TABLE guarded (content text UNIQUE, size int)"))
        await connection.execute(
            text("ALTER TABLE guarded ADD CONSTRAINT ck_guarded_size CHECK (size > 0)")
        )
        await connection.execute(text("GRANT SELECT, INSERT ON guarded TO knowledge_app"))
    yield
    async with owner_engine.begin() as connection:
        await connection.execute(text("DROP TABLE guarded"))


@pytest.mark.parametrize(
    ("statement", "value", "kind", "expected"),
    [
        ("INSERT INTO guarded VALUES (:value, 0)", "secret-1", "CheckViolation", "guarded_size"),
        (
            "INSERT INTO guarded SELECT :value, length(:value) FROM generate_series(1, 2)",
            "secret-1",
            "UniqueViolation",
            "guarded_content_key",
        ),
        ("SELECT CAST(:value AS int)", "secret-1", "InvalidTextRepresentation", "22P02"),
        ("SELECT CAST(:value AS json)", "secret-1", "InvalidTextRepresentation", "22P02"),
    ],
)
@pytest.mark.usefixtures("table_with_rules")
async def test_an_error_does_not_show_what_a_row_holds(
    app_engine: AsyncEngine, statement: str, value: str, kind: str, expected: str
) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(DBAPIError) as caught:
            await connection.execute(text(statement), {"value": value})

    error = caught.value
    assert type(error.orig).__name__ == kind
    assert expected in str(error)
    assert expected in str(error.orig)
    # The traceback also prints the errors that led to this one.
    assert value not in "".join(traceback.format_exception(error))


async def test_a_database_error_is_described_without_its_message(app_engine: AsyncEngine) -> None:
    async with app_engine.connect() as connection:
        with pytest.raises(DBAPIError) as caught:
            await connection.execute(text("SELECT 1 / 0 AS secret"))

    assert describe_database_error(caught.value) == "DataError (SQLSTATE 22012)"


def test_an_error_without_a_code_is_described_by_its_name() -> None:
    assert describe_database_error(PoolTimeoutError("secret")) == "TimeoutError"
