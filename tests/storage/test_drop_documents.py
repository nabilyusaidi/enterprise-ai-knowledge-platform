"""Migration 0012 drops the tables for documents, and nothing else."""

from collections.abc import Iterator

import psycopg
import pytest
from psycopg import sql
from table_rows import DOCUMENT_ROWS, ROWS

from knowledge_platform.storage import DatabaseSettings, metadata
from knowledge_platform.storage.migrate import main, migrate

BEFORE = "0011"
DROPPED = ("documents", "chunks")
# The position that an older worker saved for the runbooks.
OLD_POSITION = (
    "INSERT INTO connector_positions (source, instance, cursor)"
    " VALUES ('runbooks', 'repository', 'c-2')"
)
# Tables, indexes, numberings, rights, rules, triggers and functions, without what belongs to the
# dropped tables. xmin is left out: the server rewrites some of these lines for its own use.
STRUCTURE = """
    SELECT 'relation', c.relname, c.relkind::text, c.relacl::text, c.reloptions::text
    FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
    UNION ALL
    SELECT 'column', a.attrelid::regclass::text, a.attname, a.attacl::text,
        format('%s %s %s', format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attstattarget)
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
    WHERE c.relnamespace = 'public'::regnamespace AND a.attnum > 0
    UNION ALL
    SELECT 'rule', conrelid::regclass::text, conname, pg_get_constraintdef(oid), NULL
    FROM pg_constraint WHERE connamespace = 'public'::regnamespace
    UNION ALL
    SELECT 'trigger', tgrelid::regclass::text, tgname, pg_get_triggerdef(oid), NULL
    FROM pg_trigger WHERE NOT tgisinternal
    UNION ALL
    SELECT 'function', proname, prosrc, proacl::text, NULL
    FROM pg_proc WHERE pronamespace = 'public'::regnamespace
    UNION ALL
    SELECT 'extension', extname, extversion, NULL, NULL FROM pg_extension
    ORDER BY 1, 2, 3, 4, 5
"""

type Rows = list[tuple[object, ...]]


@pytest.fixture
def connection(empty_database: DatabaseSettings) -> Iterator[psycopg.Connection]:
    """The owner account on the new database. Every statement is saved at once."""
    with psycopg.connect(
        host=empty_database.host,
        port=empty_database.port,
        dbname=empty_database.name,
        user=empty_database.account,
        password=empty_database.password.get_secret_value(),
        connect_timeout=empty_database.connect_timeout_seconds,
        autocommit=True,
    ) as connection:
        yield connection


def _fill(connection: psycopg.Connection) -> None:
    for statement in (*ROWS, OLD_POSITION, *DOCUMENT_ROWS):
        connection.execute(statement, {"text": "some text"})


def _kept_rows(connection: psycopg.Connection) -> dict[str, Rows]:
    """Every row of every other table. xmin shows a row that was written again unchanged."""
    return {
        table.name: connection.execute(
            sql.SQL("SELECT xmin::text, * FROM {} ORDER BY 2, 3").format(
                sql.Identifier(table.name)
            )
        ).fetchall()
        for table in metadata.sorted_tables
    }


def _structure(connection: psycopg.Connection) -> Rows:
    return connection.execute(STRUCTURE).fetchall()


def _belongs_to_a_dropped_table(line: tuple[object, ...]) -> bool:
    return any(name in str(line[1]) for name in DROPPED)


@pytest.mark.parametrize("with_rows", [False, True], ids=["empty", "with documents"])
def test_only_the_tables_for_documents_go(
    empty_database: DatabaseSettings, connection: psycopg.Connection, with_rows: bool
) -> None:
    migrate(empty_database, revision=BEFORE)
    if with_rows:
        _fill(connection)
    rows = _kept_rows(connection)
    assert all(rows.values()) == with_rows
    structure = _structure(connection)
    assert any(_belongs_to_a_dropped_table(line) for line in structure)

    migrate(empty_database)

    assert _kept_rows(connection) == rows
    kept = [line for line in structure if not _belongs_to_a_dropped_table(line)]
    assert _structure(connection) == kept
    assert any(line[:2] == ("extension", "vector") for line in kept)


def test_a_view_that_somebody_made_on_a_table_stops_the_update(
    empty_database: DatabaseSettings,
    connection: psycopg.Connection,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    migrate(empty_database, revision=BEFORE)
    _fill(connection)
    connection.execute("CREATE VIEW made_by_hand AS SELECT title FROM documents")
    rows, structure = _kept_rows(connection), _structure(connection)
    monkeypatch.setenv("DATABASE_NAME", empty_database.name)

    assert main() == 1

    assert "changed nothing" in caplog.text
    assert "view made_by_hand depends on table documents" in caplog.text
    assert (_kept_rows(connection), _structure(connection)) == (rows, structure)
    assert connection.execute("SELECT title FROM made_by_hand ORDER BY 1").fetchall() == [
        ("A",),
        ("B",),
    ]
