"""Where each connector stopped."""

from sqlalchemy import Column, DateTime, Table, Text, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.storage.schema import metadata

connector_positions = Table(
    "connector_positions",
    metadata,
    Column("source", Text, primary_key=True),
    Column("instance", Text, primary_key=True),
    Column("cursor", Text, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)


class DatabaseCheckpointStore:
    """A CheckpointStore that works inside the caller's transaction and never commits.

    Store a page and save its position on the same connection. Then both are kept, or neither.
    """

    def __init__(self, connection: AsyncConnection) -> None:
        self._connection = connection

    async def load(self, source: str, instance: str) -> str | None:
        return await self._connection.scalar(
            select(connector_positions.c.cursor).where(
                connector_positions.c.source == source,
                connector_positions.c.instance == instance,
            )
        )

    async def save(self, source: str, instance: str, cursor: str) -> None:
        statement = insert(connector_positions).values(
            source=source, instance=instance, cursor=cursor
        )
        await self._connection.execute(
            statement.on_conflict_do_update(
                index_elements=[connector_positions.c.source, connector_positions.c.instance],
                set_={"cursor": statement.excluded.cursor, "updated_at": func.now()},
            )
        )
