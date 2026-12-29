"""A real database for the storage tests: new for each test session, and removed afterwards."""

import os
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.storage import (
    DatabaseAccount,
    DatabaseSettings,
    create_database_engine,
    load_database_settings,
    metadata,
)
from knowledge_platform.storage.migrate import migrate


def _run_on_server(settings: DatabaseSettings, statement: sql.Composed) -> None:
    # Creating and dropping a database cannot happen inside a transaction.
    with psycopg.connect(
        host=settings.host,
        port=settings.port,
        dbname=settings.name,
        user=settings.account,
        password=settings.password.get_secret_value(),
        connect_timeout=settings.connect_timeout_seconds,
        autocommit=True,
    ) as connection:
        connection.execute(statement)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@contextmanager
def _new_database() -> Iterator[DatabaseSettings]:
    if "DATABASE_OWNER_PASSWORD" not in os.environ:
        reason = "no database is configured, see docs/setup/database.md"
        if os.environ.get("CI"):
            pytest.fail(reason)
        pytest.skip(reason)
    server = load_database_settings(os.environ, DatabaseAccount.OWNER)
    # A name of its own lets several test runs share one server.
    settings = server.model_copy(update={"name": f"test_{uuid4().hex}"})
    name = sql.Identifier(settings.name)
    _run_on_server(server, sql.SQL("CREATE DATABASE {}").format(name))
    try:
        yield settings
    finally:
        _run_on_server(server, sql.SQL("DROP DATABASE {} WITH (FORCE)").format(name))


@pytest.fixture
def empty_database() -> Iterator[DatabaseSettings]:
    """Settings of the owner account, for a new database without any migration."""
    with _new_database() as settings:
        yield settings


@pytest.fixture(scope="session")
def owner_settings() -> Iterator[DatabaseSettings]:
    """Settings of the owner account, for a database with every migration."""
    with _new_database() as settings:
        migrate(settings)
        yield settings


@pytest.fixture(scope="module")
def own_database() -> Iterator[DatabaseSettings]:
    """Like `owner_settings`, but for one test module, which can keep its rows between tests."""
    with _new_database() as settings:
        migrate(settings)
        yield settings


@pytest.fixture(scope="session")
def app_settings(owner_settings: DatabaseSettings) -> DatabaseSettings:
    return load_database_settings(os.environ, DatabaseAccount.APP).model_copy(
        update={"name": owner_settings.name}
    )


@pytest.fixture
async def owner_engine(owner_settings: DatabaseSettings) -> AsyncIterator[AsyncEngine]:
    """The owner account, with every table empty."""
    engine = create_database_engine(owner_settings)
    try:
        tables = ", ".join(
            engine.dialect.identifier_preparer.format_table(table)
            for table in metadata.sorted_tables
        )
        if tables:
            async with engine.begin() as connection:
                await connection.exec_driver_sql(f"TRUNCATE {tables} RESTART IDENTITY CASCADE")
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def app_engine(
    owner_engine: AsyncEngine, app_settings: DatabaseSettings
) -> AsyncIterator[AsyncEngine]:
    """The account the platform runs with. Every table is empty."""
    engine = create_database_engine(app_settings)
    try:
        yield engine
    finally:
        await engine.dispose()
