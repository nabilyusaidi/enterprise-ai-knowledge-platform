"""The limits of a saved action: how large each part may be, and when a case has room for a try."""

import json
from collections.abc import Mapping
from hashlib import sha256
from typing import TYPE_CHECKING, NamedTuple

from knowledge_platform.core.connector import (
    MAX_RECEIPT_BYTES_BESIDE_PREVIOUS,
    NOT_STORABLE,
    ActionReceipt,
    LeftOut,
    storable_text,
)
from knowledge_platform.core.tools import InputError

if TYPE_CHECKING:
    from knowledge_platform.core.actions import ActionCase, ActionLogEntry

# Also listed in docs/interfaces.md. They apply to a new proposal and a new step only, so a stored
# case that is larger still loads.
# The limit of a comment also decides how the comment of a failure is shortened. With another
# value, a failure that was shortened before the change is not recognised when it is sent again.
# The case id is part of database indexes, which refuse an entry of about 2,700 bytes.
MAX_CASE_ID_BYTES = 200
# As many bytes as a SourceRef takes characters, so the names always fit in the receipt.
MAX_SOURCE_BYTES = 63
MAX_INSTANCE_BYTES = 63
MAX_PERSON_BYTES = 300
MAX_REASON_LENGTH = 4_000
MAX_COMMENT_LENGTH = 4_000
MAX_CITATIONS = 200
MAX_ACCESS_LABELS = 50
# Of the JSON as it is stored, where a letter outside ASCII takes 6 or 12 bytes.
MAX_ARGUMENTS_BYTES = 100_000
# Higher than for the arguments, because without the old values nobody can undo the action.
MAX_PREVIOUS_BYTES = 500_000
# Of a whole case. Checked before a try starts, never for a result: see `has_room_for_a_try`.
MAX_STEPS = 100
MAX_CASE_BYTES = 4_000_000

# Texts are stored in UTF-8, so a character takes up to 4 bytes.
_MAX_COMMENT_BYTES = 4 * MAX_COMMENT_LENGTH
_MAX_SMALL_RESULT_BYTES = MAX_RECEIPT_BYTES_BESIDE_PREVIOUS + _MAX_COMMENT_BYTES
# A decision that closes a case has no arguments.
_MAX_CLOSING_BYTES = MAX_PERSON_BYTES + _MAX_COMMENT_BYTES
# More than the columns of a fixed kind take in a row: numbers, times, event, status and mode.
_ROW_BYTES = 200
# The id of a started try.
_START_COMMENT_BYTES = 36


class Size(NamedTuple):
    found: int
    limit: int
    unit: str


def case_sizes(case: ActionCase) -> dict[str, Size]:
    return {
        "case_id": Size(len(case.case_id.encode()), MAX_CASE_ID_BYTES, "bytes"),
        "source": Size(len(case.source.encode()), MAX_SOURCE_BYTES, "bytes"),
        "instance": Size(len(case.instance.encode()), MAX_INSTANCE_BYTES, "bytes"),
        "reason": Size(len(case.reason), MAX_REASON_LENGTH, "characters"),
        "citations": Size(len(case.citations), MAX_CITATIONS, "items"),
        "access_labels": Size(len(case.access_labels), MAX_ACCESS_LABELS, "items"),
    }


def step_sizes(entry: ActionLogEntry) -> dict[str, Size]:
    arguments = "" if entry.arguments is None else _stored_json(entry.arguments)
    return {
        "person": Size(len((entry.person or "").encode()), MAX_PERSON_BYTES, "bytes"),
        "comment": Size(len(entry.comment), MAX_COMMENT_LENGTH, "characters"),
        "arguments": Size(len(arguments), MAX_ARGUMENTS_BYTES, "bytes"),
    }


def refuse_too_large(sizes: Mapping[str, Size]) -> None:
    problems = {
        name: f"has more than {size.limit} {size.unit}"
        for name, size in sizes.items()
        if size.found > size.limit
    }
    if problems:
        raise InputError(problems)


def has_room_for_a_try(case: ActionCase, open_tries: int) -> bool:
    """Whether another try fits, and everything that can follow it and the open tries.

    That is the start, a result and the decision after it for each try, and a person who rejects
    the case meanwhile. Only one result has room for its old values.
    """
    tries = open_tries + 1
    new_steps = 1 + 2 * tries + 1
    needed = (
        MAX_PREVIOUS_BYTES
        + _small_rest(case, tries)
        + _MAX_CLOSING_BYTES
        + 2 * _row_bytes(case)
        + _START_COMMENT_BYTES
    )
    return len(case.log) + new_steps <= MAX_STEPS and stored_bytes(case) + needed <= MAX_CASE_BYTES


def has_room_for_old_values(case: ActionCase, open_tries: int, *, belongs_to_a_try: bool) -> bool:
    """Whether the last step of the case, a result, can keep its old values.

    A result that no open try asked for must not take the room that the open ones need.
    """
    needed = _small_rest(case, open_tries) + _MAX_CLOSING_BYTES + _row_bytes(case)
    if open_tries and not belongs_to_a_try:
        needed += MAX_PREVIOUS_BYTES
    return stored_bytes(case) + needed <= MAX_CASE_BYTES


def _small_rest(case: ActionCase, tries: int) -> int:
    """The bytes of a result without old values and the decision after it, for each try."""
    return tries * (_MAX_SMALL_RESULT_BYTES + _MAX_CLOSING_BYTES + 2 * _row_bytes(case))


def stored_bytes(case: ActionCase) -> int:
    """The size of the case in the database, before PostgreSQL compresses it."""
    texts = (case.source, case.instance, case.action, case.reason, *case.access_labels)
    citations = [citation.model_dump(mode="json") for citation in case.citations]
    return (
        sum(len(text.encode()) for text in texts)
        + len(_stored_json(citations))
        + sum(_stored_bytes_of_step(entry) for entry in case.log)
        + _row_bytes(case) * (1 + len(case.log))
    )


def _stored_bytes_of_step(entry: ActionLogEntry) -> int:
    parts = (entry.arguments, entry.receipt and entry.receipt.model_dump(mode="json"))
    return sum(len(text.encode()) for text in (entry.person or "", entry.comment)) + sum(
        len(_stored_json(part)) for part in parts if part is not None
    )


def _row_bytes(case: ActionCase) -> int:
    return _ROW_BYTES + len(case.case_id.encode())


def _stored_json(value: object) -> str:
    """The JSON in the size the database stores it. It is ASCII, so its length is in bytes."""
    # Read-only mappings are no dicts. What was accepted once is counted whatever its depth.
    return json.dumps(value, sort_keys=True, default=dict)


def storable_comment(comment: object) -> str:
    """The comment of a result is often the text of an error, so it can hold anything."""
    if not isinstance(comment, str):
        return NOT_STORABLE
    return storable_text(comment, MAX_COMMENT_LENGTH)


def within_its_limit(receipt: ActionReceipt, smaller: ActionReceipt) -> ActionReceipt:
    """Return the receipt, or `smaller` when its old values are too large by themselves.

    `smaller` is the same receipt from `without_old_values`.
    """
    left_out = smaller.previous_left_out
    if receipt.previous is None or left_out is None:
        return receipt
    return receipt if left_out.size_bytes <= MAX_PREVIOUS_BYTES else smaller


def without_old_values(receipt: ActionReceipt) -> ActionReceipt:
    """Return the receipt with the size and the hash of its old values in their place."""
    if receipt.previous is None:
        return receipt
    stored = _stored_json(receipt.previous)
    left_out = LeftOut(size_bytes=len(stored), sha256=sha256(stored.encode()).hexdigest())
    return receipt.model_copy(update={"previous": None, "previous_left_out": left_out})
