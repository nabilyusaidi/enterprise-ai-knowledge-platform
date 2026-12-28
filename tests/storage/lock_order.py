"""Checks in which order a function locks its rows, without relying on lucky timing."""

import asyncio
from collections.abc import Awaitable, Callable

from sqlalchemy import Table, select, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

WAIT_SECONDS = 5
POLL_SECONDS = 0.01
# Upper case comes first by character code, and last in most languages.
FIRST, SECOND = "B", "a"

_WAITING = text(
    "SELECT count(*) FROM pg_stat_activity"
    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
)


async def locks_the_first_row_first(
    engine: AsyncEngine, table: Table, action: Callable[[AsyncConnection], Awaitable[object]]
) -> bool:
    """Hold the row FIRST, start the action, and see whether it already locked SECOND."""

    async def run() -> None:
        async with engine.begin() as connection:
            await action(connection)

    def lock(source_id: str) -> object:
        return select(table.c.id).where(table.c.source_id == source_id)

    async with engine.connect() as holder, engine.connect() as observer:
        await holder.execute(lock(FIRST).with_for_update())
        running = asyncio.create_task(run())
        try:
            async with asyncio.timeout(WAIT_SECONDS):
                while not await observer.scalar(_WAITING):
                    # The server shows a transaction the same activity until it ends.
                    await observer.rollback()
                    await asyncio.sleep(POLL_SECONDS)
            free = await observer.scalars(lock(SECOND).with_for_update(skip_locked=True))
            is_free = len(free.all()) == 1
            await observer.rollback()
        finally:
            await holder.rollback()
            await running
    return is_free
