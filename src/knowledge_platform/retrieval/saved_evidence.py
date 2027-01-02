"""The one way to read saved evidence. Its source decides whether the person may still read it."""

import asyncio
import logging
from collections.abc import Iterable, Mapping, Set
from datetime import timedelta
from enum import StrEnum
from itertools import batched
from types import MappingProxyType
from typing import Self
from uuid import UUID

from pydantic import model_validator
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from knowledge_platform.core import (
    ReadOnlyModel,
    RetrievalError,
    SavedItem,
    SourceChecker,
    SourceRef,
    SourceState,
    TemporaryRetrievalError,
    describe_crash,
)
from knowledge_platform.storage import (
    LoadedEvidence,
    SavedEvidence,
    describe_database_error,
    is_database_outage,
    load_evidence,
)

logger = logging.getLogger(__name__)

# Different items that the source is asked about, for one page. Repeats count once.
MAX_ASKED = 1000
# The most different items in one question to the source.
ITEMS_PER_QUESTION = 100
# All ids of one page, with repeats and sources that are not asked. It limits the memory.
MAX_EVIDENCE = 5000
# For the database and the source together.
TIME_LIMIT = timedelta(seconds=15)


class EvidenceState(StrEnum):
    """What one person may know about saved evidence. Only the first three come with the copy.

    `NOT_COMPARED`: the saved access label decides, because this source is not asked.
    `NOT_CONFIRMED`: no access, deleted, never saved, or in doubt. These are not told apart.
    `NO_ANSWER`: the source did not answer, or no time was left to ask it. Trying again can help.
    `CHECK_FAILED`: the source refused the question, its answer cannot be used, or nobody can be
        asked about this source.
    `DAMAGED`: the saved copy no longer fits its own hash, or cannot be read.
    """

    UNCHANGED = "unchanged"
    CHANGED = "changed"
    NOT_COMPARED = "not_compared"
    NOT_CONFIRMED = "not_confirmed"
    NO_ANSWER = "no_answer"
    CHECK_FAILED = "check_failed"
    DAMAGED = "damaged"


_READABLE = frozenset({EvidenceState.UNCHANGED, EvidenceState.CHANGED, EvidenceState.NOT_COMPARED})
_STATES = MappingProxyType(
    {
        SourceState.UNCHANGED: EvidenceState.UNCHANGED,
        SourceState.CHANGED: EvidenceState.CHANGED,
        SourceState.NOT_CONFIRMED: EvidenceState.NOT_CONFIRMED,
    }
)


class CheckedEvidence(ReadOnlyModel):
    """`saved` is the copy from when it was saved, and None when the person may not read it."""

    evidence_id: UUID
    state: EvidenceState
    saved: SavedEvidence | None = None

    @model_validator(mode="after")
    def _has_a_copy_only_when_readable(self) -> Self:
        if self.can_be_read != (self.saved is not None):
            raise ValueError("a copy belongs to evidence that can be read, and to no other")
        return self

    @property
    def can_be_read(self) -> bool:
        return self.state in _READABLE


async def read_saved_evidence(
    engine: AsyncEngine,
    evidence_ids: Iterable[UUID],
    checker: SourceChecker,
    *,
    access_labels: Set[str],
    time_limit: timedelta = TIME_LIMIT,
) -> tuple[CheckedEvidence, ...]:
    """Return each piece of evidence once, in the order asked for, as this person may see it.

    `checker` asks the source of the evidence as the person who is looking. It also names the
    sources where the saved label decides. Evidence from any other source is hidden.

    Raises RetrievalError when the database cannot be read, and ValueError for more than
    MAX_EVIDENCE ids, for more than MAX_ASKED different items to ask about, or for a checker that
    lets its own source go by its label.
    """
    wanted = tuple(dict.fromkeys(evidence_ids))
    source, by_label = checker.source, frozenset(checker.sources_by_label)
    if len(wanted) > MAX_EVIDENCE:
        raise ValueError(f"at most {MAX_EVIDENCE} pieces of evidence can be read at once")
    if source in by_label:
        raise ValueError("a source that can be asked must not go by its saved label")
    if not wanted:
        return ()
    deadline = asyncio.get_running_loop().time() + time_limit.total_seconds()
    # The connection is given back before the source is asked, which can take long.
    loaded = await _load(engine, wanted, frozenset(access_labels), deadline)
    items = {
        saved.evidence_id: SavedItem(ref=saved.evidence.record.ref, source_hash=saved.source_hash)
        for saved in loaded.evidence
        if saved.evidence.record.ref.source == source
    }
    unknown = [
        saved.evidence_id
        for saved in loaded.evidence
        if saved.evidence.record.ref.source not in {source, *by_label}
    ]
    if unknown:
        logger.error(
            "No way to check the source of saved evidence items=%d first evidence_id=%s",
            len(unknown),
            unknown[0],
        )
    answers = await _ask_all(checker, items.values(), deadline)

    def checked(saved: SavedEvidence) -> CheckedEvidence:
        evidence_id = saved.evidence_id
        if evidence_id in items:
            state = answers[items[evidence_id]]
        elif saved.evidence.record.ref.source in by_label:
            state = EvidenceState.NOT_COMPARED
        else:
            state = EvidenceState.CHECK_FAILED
        return CheckedEvidence(
            evidence_id=evidence_id, state=state, saved=saved if state in _READABLE else None
        )

    found = {saved.evidence_id: checked(saved) for saved in loaded.evidence}
    damaged = frozenset(loaded.damaged)
    return tuple(
        found.get(evidence_id)
        or CheckedEvidence(
            evidence_id=evidence_id,
            state=EvidenceState.DAMAGED if evidence_id in damaged else EvidenceState.NOT_CONFIRMED,
        )
        for evidence_id in wanted
    )


async def _load(
    engine: AsyncEngine, wanted: tuple[UUID, ...], access_labels: frozenset[str], deadline: float
) -> LoadedEvidence:
    try:
        async with asyncio.timeout_at(deadline), engine.connect() as connection:
            return await load_evidence(connection, wanted, access_labels)
    except SQLAlchemyError as error:
        reason, is_temporary = describe_database_error(error), is_database_outage(error)
    except OSError as error:
        # Also the time limit, because TimeoutError is an OSError.
        reason, is_temporary = type(error).__name__, True
    # Raised out here, so that the first error and what it holds are not attached.
    problem = TemporaryRetrievalError if is_temporary else RetrievalError
    raise problem(f"the saved evidence could not be read: {reason}")


async def _ask_all(
    checker: SourceChecker, items: Iterable[SavedItem], deadline: float
) -> Mapping[SavedItem, EvidenceState]:
    """Ask about all items in as few questions as possible, one after the other.

    An item that is not reached in time has no answer.
    """
    # Other saved forms of the same item go into the same question, and count once.
    forms: dict[SourceRef, list[SavedItem]] = {}
    for item in dict.fromkeys(items):
        forms.setdefault(item.ref, []).append(item)
    if len(forms) > MAX_ASKED:
        raise ValueError(f"at most {MAX_ASKED} different items can be asked about at once")
    waiting = [
        tuple(item for ref in refs for item in forms[ref])
        for refs in batched(forms, ITEMS_PER_QUESTION, strict=False)
    ]
    answers: dict[SavedItem, EvidenceState] = {}
    while waiting and asyncio.get_running_loop().time() < deadline:
        answers |= await _ask(checker, waiting.pop(0), deadline)
    unasked = [item for question in waiting for item in question]
    if unasked:
        logger.warning(
            "No time was left to check saved evidence source=%s items=%d",
            checker.source,
            len(unasked),
        )
    return answers | dict.fromkeys(unasked, EvidenceState.NO_ANSWER)


async def _ask(
    checker: SourceChecker, items: tuple[SavedItem, ...], deadline: float
) -> Mapping[SavedItem, EvidenceState]:
    """Ask one question. A failure of any kind counts for every item in it, and for no other."""
    try:
        async with asyncio.timeout_at(deadline):
            answer = await checker.check_saved(items)
        return {item: _STATES[answer[item]] for item in items}
    except Exception as error:  # noqa: BLE001
        # Whatever went wrong, nothing is confirmed. The message can hold content.
        logger.warning(
            "Saved evidence could not be checked source=%s items=%d error=%s",
            checker.source,
            len(items),
            describe_crash(error),
        )
        is_temporary = isinstance(error, TemporaryRetrievalError | TimeoutError)
    return dict.fromkeys(
        items, EvidenceState.NO_ANSWER if is_temporary else EvidenceState.CHECK_FAILED
    )
