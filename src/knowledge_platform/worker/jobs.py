"""The jobs that read a source."""

import json
from enum import StrEnum

from sqlalchemy.ext.asyncio import AsyncConnection

from knowledge_platform.core import ReadOnlyModel
from knowledge_platform.storage import NewJob, add_job, has_open_job

SCHEDULED_TRIES = 3
# Nothing asks for a reread again by itself, and it can lose several tries to a long normal read.
REREAD_TRIES = 20


class JobKind(StrEnum):
    READ = "read_source"
    REREAD = "reread_source"


ALL_KINDS = frozenset(JobKind)
# Named one by one, so a new kind stays until somebody decides that its key may be used again.
REMOVABLE_KINDS = frozenset({JobKind.READ, JobKind.REREAD})


class ReadPayload(ReadOnlyModel):
    """Which source to read. `remove_missing` counts only for a reread."""

    source: str
    instance: str
    remove_missing: bool = False


async def add_read_job(
    connection: AsyncConnection, kind: JobKind, payload: ReadPayload, *, moment: int
) -> bool:
    """Add a job for this moment, in seconds. Returns False when it was not needed.

    A source with an open job gets no scheduled one, so a wait that it asked for is kept.
    """
    same_source = {"source": payload.source, "instance": payload.instance}
    blocking = ALL_KINDS if kind is JobKind.READ else frozenset({JobKind.REREAD})
    if await has_open_job(connection, blocking, same_source):
        return False
    # The moment is in the key, because no second job gets the key while the first is stored.
    key = json.dumps([payload.source, payload.instance, moment], ensure_ascii=False)
    tries = SCHEDULED_TRIES if kind is JobKind.READ else REREAD_TRIES
    job = NewJob(kind=kind, key=key, payload=payload.model_dump(), max_attempts=tries)
    return (await add_job(connection, job)).created
