"""Where each connector stopped."""

from sqlalchemy import Column, DateTime, Table, Text, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import PositionMovedError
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

    async def save(self, source: str, instance: str, cursor: str, *, expected: str | None) -> None:
        """Save the position when it still is `expected`, or raise PositionMovedError.

        A second reader of the same source waits here until the first one commits or rolls back.
        """
        if expected is None:
            statement = (
                insert(connector_positions)
                .values(source=source, instance=instance, cursor=cursor)
                .on_conflict_do_nothing(index_elements=["source", "instance"])
            )
        else:
            statement = (
                update(connector_positions)
                .where(
                    connector_positions.c.source == source,
                    connector_positions.c.instance == instance,
                    connector_positions.c.cursor == expected,
                )
                .values(cursor=cursor, updated_at=func.now())
            )
        saved = await self._connection.scalar(statement.returning(connector_positions.c.source))
        if saved is None:
            raise _moved(source, instance)

    async def check(self, source: str, instance: str, *, expected: str | None) -> None:
        """Hold the position where it is. Raises PositionMovedError when it is not `expected`.

        A position that was never saved cannot be held: another reader may still save the first.
        """
        found = await self._connection.scalar(
            select(connector_positions.c.cursor)
            .where(
                connector_positions.c.source == source,
                connector_positions.c.instance == instance,
            )
            .with_for_update()
        )
        if found != expected:
            raise _moved(source, instance)


def _moved(source: str, instance: str) -> PositionMovedError:
    return PositionMovedError(f"another reader moved the position of {source!r} {instance!r}")
