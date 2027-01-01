"""The rules of the tables for documents, which nothing writes or reads any more.

An existing install still holds them, with the rights of the app account, until a later migration
drops them. These tests go with the tables.
"""

from collections.abc import AsyncIterator

import pytest
from app_rights import app_rights
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

pytestmark = pytest.mark.anyio

ADD_DOCUMENT = text(
    "INSERT INTO documents (source, instance, source_id, kind, title, access_label, updated_at,"
    " text, metadata, content_hash, chunks_hash) VALUES ('runbooks', 'samples', 'a.md',"
    " 'runbook', 'A', :label, now(), 'whole', '{}', '', '') RETURNING id"
)
ADD_CHUNK = text(
    "INSERT INTO chunks (document_id, passage, text, splitting_version, embedding,"
    " embedding_model) VALUES (:document, 0, 'whole', '1', CAST(:embedding AS vector), :model)"
)


@pytest.fixture
async def connection(app_engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """The app account, in a transaction that is never saved."""
    async with app_engine.connect() as connection:
        yield connection


@pytest.mark.parametrize("label", [None, "Not A Label"])
async def test_the_database_refuses_a_bad_access_label(
    connection: AsyncConnection, label: str | None
) -> None:
    with pytest.raises(IntegrityError, match="access_label"):
        await connection.execute(ADD_DOCUMENT, {"label": label})


@pytest.mark.parametrize("table", ["documents", "chunks"])
async def test_the_app_account_cannot_empty_a_table(
    connection: AsyncConnection, table: str
) -> None:
    with pytest.raises(DBAPIError, match=f"permission denied for table {table}"):
        await connection.execute(text(f"TRUNCATE {table}"))


async def test_the_app_account_has_only_the_rights_it_needs(owner_engine: AsyncEngine) -> None:
    changeable = (
        "kind",
        "title",
        "access_label",
        "updated_at",
        "text",
        "metadata",
        "content_hash",
        "chunks_hash",
        "embedding_due_at",
        "embedding_tries",
        "embedding_error",
    )

    async with owner_engine.connect() as connection:
        assert await app_rights(connection, "documents") == {"SELECT", "INSERT", "DELETE"} | {
            f"UPDATE ({name})" for name in changeable
        }
        assert await app_rights(connection, "chunks") == {
            "SELECT",
            "INSERT",
            "DELETE",
            # The text of a chunk never changes.
            "UPDATE (embedding)",
            "UPDATE (embedding_model)",
        }


async def test_the_database_refuses_an_embedding_of_another_size(
    connection: AsyncConnection,
) -> None:
    document = await connection.scalar(ADD_DOCUMENT, {"label": "soc"})
    values = {"document": document, "embedding": "[1,2]", "model": "model-a"}

    with pytest.raises(DBAPIError, match="SQLSTATE 22000"):
        await connection.execute(ADD_CHUNK, values)


async def test_a_chunk_needs_its_document(connection: AsyncConnection) -> None:
    with pytest.raises(IntegrityError, match="document"):
        await connection.execute(ADD_CHUNK, {"document": 1, "embedding": None, "model": None})


@pytest.mark.parametrize("change", ["embedding_tries = 1", "embedding_error = 'Timeout'"])
async def test_a_failure_has_both_a_try_and_an_error(
    connection: AsyncConnection, change: str
) -> None:
    await connection.execute(ADD_DOCUMENT, {"label": "soc"})

    with pytest.raises(IntegrityError, match="embedding_failure"):
        await connection.execute(text(f"UPDATE documents SET {change}"))  # noqa: S608 - fixed
