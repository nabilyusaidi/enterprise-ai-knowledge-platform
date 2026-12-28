"""Connections to PostgreSQL."""

from types import MappingProxyType

from sqlalchemy import URL
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from knowledge_platform.storage.settings import DatabaseSettings

MILLISECONDS = 1000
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
        "options": f"-c statement_timeout={statement_timeout}",
        "sslmode": settings.ssl_mode,
        # A false server cannot ask for the password as plain text.
        "require_auth": "scram-sha-256",
        **_NETWORK_CHECKS,
    }


def create_database_engine(settings: DatabaseSettings) -> AsyncEngine:
    """Create the engine a process shares. The caller disposes of it at shutdown."""
    return create_async_engine(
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
