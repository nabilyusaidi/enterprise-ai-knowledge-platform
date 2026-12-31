"""Connections to PostgreSQL."""

from types import MappingProxyType

import psycopg
from sqlalchemy import URL, Engine, ExceptionContext, event
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from knowledge_platform.storage.settings import DatabaseSettings

MILLISECONDS = 1000
# The SQLSTATE class of values the server cannot read. Its main message quotes the value.
_BAD_VALUE_CLASS = "22"
# No connection, no room (disk, memory or connections), and a server that is stopping.
_OUTAGE_CLASSES = ("08", "53", "57P")
# The server cannot report anything when the network to it is gone. These give up after about
# 25 seconds without a sign of life, also while a query is running.
_NETWORK_CHECKS = MappingProxyType(
    {
        "keepalives": 1,
        "keepalives_idle": 10,
        "keepalives_interval": 5,
        "keepalives_count": 3,
        # In milliseconds. On Linux this one decides when a connection is given up.
        "tcp_user_timeout": 25_000,
    }
)


def database_url(settings: DatabaseSettings) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=settings.account,
        password=settings.password.get_secret_value(),
        host=settings.host,
        port=settings.port,
        database=settings.name,
    )


def connection_arguments(
    settings: DatabaseSettings, *, statement_timeout_seconds: int
) -> dict[str, str | int]:
    """The limits and the protection that every connection uses."""
    statement_timeout = statement_timeout_seconds * MILLISECONDS
    return {
        "connect_timeout": settings.connect_timeout_seconds,
        # In another time zone, a time at the edge of year 1 or 9999 cannot be read by Python.
        "options": f"-c statement_timeout={statement_timeout} -c timezone=UTC",
        "sslmode": settings.ssl_mode,
        # A false server cannot ask for the password as plain text.
        "require_auth": "scram-sha-256",
        **_NETWORK_CHECKS,
    }


def create_database_engine(settings: DatabaseSettings) -> AsyncEngine:
    """Create the engine a process shares. The caller disposes of it at shutdown."""
    engine = create_async_engine(
        database_url(settings),
        pool_size=settings.pool_size,
        max_overflow=0,
        pool_timeout=settings.pool_timeout_seconds,
        pool_pre_ping=True,
        # Source text can hold passwords, and error messages end up in logs.
        hide_parameters=True,
        connect_args=connection_arguments(
            settings, statement_timeout_seconds=settings.statement_timeout_seconds
        ),
    )
    hide_row_values(engine.sync_engine)
    return engine


def hide_row_values(engine: Engine) -> None:
    """Keep stored values out of error messages, which end up in logs.

    The server adds details such as the whole refused row. The class of the error, its SQLSTATE
    and its main message, with the name of the constraint, stay.

    The values are still in `error.orig.diag` and `error.params`, so never log those. A message
    raised by a trigger is kept as it is, so triggers must not put stored text in it.
    """
    event.listen(engine, "handle_error", _shorten_message)


def describe_database_error(error: SQLAlchemyError) -> str:
    """Name the error and its SQLSTATE, for a log. Its message is left out: it can hold values."""
    sqlstate = getattr(getattr(error, "orig", None), "sqlstate", None)
    name = type(error).__name__
    return name if sqlstate is None else f"{name} (SQLSTATE {sqlstate})"


def is_database_outage(error: Exception) -> bool:
    """Say whether the database could not be used at all, whatever was asked of it.

    A statement that took too long is not an outage: it can fail the same way every time.
    """
    if isinstance(error, PoolTimeoutError):
        return True
    if not isinstance(error, DBAPIError):
        return False
    sqlstate = getattr(error.orig, "sqlstate", None)
    if sqlstate is None:
        # The driver noticed it by itself, for example a connection that was refused or lost.
        return error.connection_invalidated or isinstance(
            error.orig, psycopg.OperationalError | psycopg.InterfaceError
        )
    return error.connection_invalidated or sqlstate.startswith(_OUTAGE_CLASSES)


def _shorten_message(context: ExceptionContext) -> None:
    error = context.original_exception
    # Without a SQLSTATE the message comes from the driver, which adds no values.
    if not isinstance(error, psycopg.Error) or error.sqlstate is None:
        return
    quotes_value = error.sqlstate.startswith(_BAD_VALUE_CLASS)
    reason = "the server cannot read a value" if quotes_value else error.diag.message_primary
    message = f"{reason} (SQLSTATE {error.sqlstate})"
    # Both are changed in place: a replacement would still carry the original as its cause.
    error.args = (message,)
    if context.sqlalchemy_exception is not None:
        kind = type(error)
        context.sqlalchemy_exception.args = (f"({kind.__module__}.{kind.__name__}) {message}",)
