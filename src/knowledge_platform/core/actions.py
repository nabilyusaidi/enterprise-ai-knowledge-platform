"""The action contract: the platform proposes, a person decides, and every step is logged."""

import json
import re
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from itertools import accumulate, pairwise, takewhile
from types import MappingProxyType
from typing import Annotated, Self
from unicodedata import category
from uuid import uuid4

from pydantic import (
    AfterValidator,
    BaseModel,
    Field,
    StrictBool,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from knowledge_platform.core.action_limits import (
    MAX_CASE_BYTES,
    MAX_COMMENT_LENGTH,
    MAX_STEPS,
    case_sizes,
    has_room_for_a_try,
    has_room_for_old_values,
    refuse_too_large,
    step_sizes,
    storable_comment,
    within_its_limit,
    without_old_values,
)
from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.connector import (
    NOT_STORABLE,
    ActionCommand,
    ActionReceipt,
    storable_text,
)
from knowledge_platform.core.fields import FieldName
from knowledge_platform.core.items import Integer, Number, RequiredText, Text, UtcDatetime
from knowledge_platform.core.json_data import JsonObject, freeze
from knowledge_platform.core.retrieval import AccessLabels, Citation, Evidence
from knowledge_platform.core.tools import UNKNOWN, InputError, check_input

_MAX_KEY_LENGTH = 300


def _reject_hidden(value: str) -> str:
    # Invisible or direction-changing characters would show the approver something else.
    if any(category(character) in {"Cc", "Cf"} and character not in "\n\t" for character in value):
        raise ValueError("must not contain invisible characters")
    return value


type VisibleText = Annotated[Text, AfterValidator(_reject_hidden)]
type ReadableText = Annotated[RequiredText, AfterValidator(_reject_hidden)]
type _Storable = (
    StrictBool
    | Integer
    | Number
    | VisibleText
    | list[_Storable]
    | dict[VisibleText, _Storable]
    | None
)
type Clock = Callable[[], datetime]

# How far two clocks may differ. Stored cases are checked with it too, so a lower value would
# make some of them unreadable.
_CLOCK_DIFFERENCE = timedelta(minutes=5)
_UTC_TIME = TypeAdapter[datetime](UtcDatetime)
_STORABLE = TypeAdapter[dict[str, object]](dict[VisibleText, _Storable])


class ActionStateError(Exception):
    """The step is not allowed at this point, for example running a rejected action."""


class ActionLimitError(ActionStateError):
    """The case has no room for another try. A person has to close it and propose it again."""


class UnexpectedResultError(ActionStateError):
    """A result that does not fit the case.

    `case` has the result as its last step. The caller saves it, or nobody can see that the action
    ran. After a `done` the case then waits for a person, who must check it. A `failed` is only
    shown, because nothing ran.
    """

    def __init__(self, message: str, case: ActionCase) -> None:
        super().__init__(message)
        self.case = case


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ApprovalMode(StrEnum):
    APPROVE_BEFORE = "approve_before"
    REVIEW_AFTER = "review_after"


class ActionStatus(StrEnum):
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    READY = "ready"
    WAITING_FOR_REVIEW = "waiting_for_review"
    FINISHED = "finished"
    REJECTED = "rejected"


class ActionEvent(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    CORRECTED = "corrected"
    STARTED = "started"
    DONE = "done"
    FAILED = "failed"
    UNEXPECTED = "unexpected"


_DECISIONS = frozenset({ActionEvent.APPROVED, ActionEvent.REJECTED, ActionEvent.CORRECTED})
_RESULTS = frozenset({ActionEvent.DONE, ActionEvent.FAILED, ActionEvent.UNEXPECTED})
_WITH_ARGUMENTS = frozenset({ActionEvent.PROPOSED, ActionEvent.CORRECTED})

# DONE is missing: where it leads depends on whether a person has decided yet. UNEXPECTED is for
# one with a receipt. Without a receipt nothing ran, and the status stays as it is.
_NEXT_STATUS = MappingProxyType(
    {
        (ActionStatus.WAITING_FOR_APPROVAL, ActionEvent.APPROVED): ActionStatus.READY,
        (ActionStatus.WAITING_FOR_APPROVAL, ActionEvent.CORRECTED): ActionStatus.READY,
        (ActionStatus.WAITING_FOR_APPROVAL, ActionEvent.REJECTED): ActionStatus.REJECTED,
        (ActionStatus.READY, ActionEvent.STARTED): ActionStatus.READY,
        (ActionStatus.READY, ActionEvent.FAILED): ActionStatus.READY,
        (ActionStatus.READY, ActionEvent.REJECTED): ActionStatus.REJECTED,
        (ActionStatus.WAITING_FOR_REVIEW, ActionEvent.APPROVED): ActionStatus.FINISHED,
        (ActionStatus.WAITING_FOR_REVIEW, ActionEvent.CORRECTED): ActionStatus.READY,
        # A case that waits for approval keeps waiting for it: nothing of it has run.
        (
            ActionStatus.WAITING_FOR_APPROVAL,
            ActionEvent.UNEXPECTED,
        ): ActionStatus.WAITING_FOR_APPROVAL,
        **{
            (status, ActionEvent.UNEXPECTED): ActionStatus.WAITING_FOR_REVIEW
            for status in ActionStatus
            if status is not ActionStatus.WAITING_FOR_APPROVAL
        },
    }
)

# The start of the comment of an unexpected result. It names the command, so it is read again.
_NOTE_STARTS = MappingProxyType(
    {
        ActionEvent.DONE: "A person must check this result.",
        ActionEvent.FAILED: "This result does not fit the case.",
    }
)
_WRONG_TIME = "It was sent with the time"
_NOTE = re.compile(
    rf"(?:{'|'.join(re.escape(start) for start in _NOTE_STARTS.values())})"
    r' It says "(?:done|failed)" for the command ("(?:[^"\\]|\\.)*+")\.'
)


class ActionLogEntry(ReadOnlyModel):
    """One step.

    `person` is set for decisions, `arguments` when they were set or changed, and `receipt` when
    the action was carried out. An unexpected result has a receipt when one came with it.
    `reported_at` is set for a result that came in with a time before the last step, because it
    was late or the clocks of two machines differ. `at` is then the time of that last step.
    """

    event: ActionEvent
    at: UtcDatetime
    reported_at: UtcDatetime | None = None
    person: ReadableText | None = None
    arguments: JsonObject | None = Field(default=None, repr=False)
    receipt: ActionReceipt | None = None
    comment: Text = ""

    @model_validator(mode="after")
    def _has_what_the_event_needs(self) -> Self:
        if (self.event in _DECISIONS) != (self.person is not None):
            raise ValueError("person is required for a decision and not allowed otherwise")
        if (self.event in _WITH_ARGUMENTS) != (self.arguments is not None):
            raise ValueError("arguments belong to a proposal or a correction only")
        needs_receipt = self.event is ActionEvent.DONE
        may_have_receipt = needs_receipt or self.event is ActionEvent.UNEXPECTED
        if (needs_receipt and self.receipt is None) or (
            not may_have_receipt and self.receipt is not None
        ):
            raise ValueError("a receipt belongs to a done action only")
        if needs_receipt and self.receipt is not None and self.receipt.ref is None:
            raise ValueError("a done action needs a receipt with a reference")
        if self.reported_at is not None:
            if self.event not in _RESULTS:
                raise ValueError("a reported time belongs to a result only")
            if self.reported_at >= self.at:
                raise ValueError("a reported time must be before the time of the step")
        return self


class ActionCase(ReadOnlyModel):
    """One proposed action and everything that happened to it.

    The status is worked out from the log, so the two can never disagree. A person needs every
    label in `access_labels` to see the case, because its text may quote the evidence.

    Every new step is compared with `clock`, the platform's own, and a start or a decision is
    refused when it is more than 5 minutes ahead. Loading a stored case never looks at the clock.

    A decision that is too large raises InputError. A result is never refused for its size or its
    time, because the action already ran: what is too large is shortened or left out, and the step
    says so.

    A try is logged with `start` and saved before it runs. Only then does `command` return what to
    do, and the result names the key of that command.
    """

    case_id: RequiredText
    source: RequiredText
    instance: RequiredText
    action: FieldName
    approval: ApprovalMode
    reason: ReadableText
    citations: Annotated[tuple[Citation, ...], Field(min_length=1)]
    access_labels: AccessLabels
    log: Annotated[tuple[ActionLogEntry, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _history_is_possible(self) -> Self:
        try:
            _status_after(self.approval, self.log)
        except ActionStateError as error:
            raise ValueError(str(error)) from error
        return self

    @property
    def status(self) -> ActionStatus:
        return _status_after(self.approval, self.log)

    def approve(
        self, *, person: str, at: datetime, comment: str = "", clock: Clock = _utc_now
    ) -> Self:
        return self._add(ActionEvent.APPROVED, at=at, clock=clock, person=person, comment=comment)

    def reject(
        self, *, person: str, at: datetime, comment: str = "", clock: Clock = _utc_now
    ) -> Self:
        """Refuse the action, or stop one that is approved but has not run."""
        return self._add(ActionEvent.REJECTED, at=at, clock=clock, person=person, comment=comment)

    def correct(
        self,
        spec: ActionSpec,
        *,
        person: str,
        at: datetime,
        arguments: Mapping[str, object],
        comment: str = "",
        clock: Clock = _utc_now,
    ) -> Self:
        """Approve with other arguments. If the action already ran, it runs again with them."""
        if spec.name != self.action:
            raise ValueError(f"expected the spec of {self.action}, got {spec.name}")
        checked = spec.check(arguments)
        # After an unexpected result, the person can have the same arguments carried out again.
        if freeze(checked) == self._versions[-1] and not self._has_result_to_check():
            raise ActionStateError("the arguments are the same, so approve instead")
        return self._add(
            ActionEvent.CORRECTED,
            at=at,
            clock=clock,
            person=person,
            arguments=checked,
            comment=comment,
        )

    def start(self, *, at: datetime, clock: Clock = _utc_now) -> Self:
        """Log that a try begins. The caller saves the case before it runs the action.

        Of two tries that start at the same time, storage then refuses one before it runs. Raises
        ActionLimitError when the case could go over a limit with the result of this try and the
        decision after it, or with those of earlier tries that have no result yet. A result itself
        is never refused, so one that no try asked for can still take a case over a limit.

        After a crash or a timeout nobody knows whether the action ran. Start another try then: its
        command has the same key, so the connector finds the item that is there.
        """
        if self.status is not ActionStatus.READY:
            raise ActionStateError(f"an action that is {self.status} cannot run")
        self._refuse_without_room()
        # The id keeps two tries apart that start in the same microsecond.
        return self._add(ActionEvent.STARTED, at=at, clock=clock, comment=f"Try {uuid4().hex}")

    def done(
        self,
        receipt: ActionReceipt,
        *,
        key: str,
        at: datetime,
        comment: str = "",
        clock: Clock = _utc_now,
    ) -> Self:
        """Log that the action ran.

        `key` is the one of the command that ran, and `at` is the time of the result. Every try
        sends its own time. Raises UnexpectedResultError when the result does not fit the case:
        another key, a second item, a time that is too late or too far ahead, no readable id, or a
        case that is not ready. The case in that error must be saved.
        """
        return self._add_result(
            ActionEvent.DONE, key=key, at=at, clock=clock, receipt=receipt, comment=comment
        )

    def failed(self, *, key: str, at: datetime, comment: str, clock: Clock = _utc_now) -> Self:
        """Log that the action surely did not run. The rules for `key` and `at` are as in `done`.

        Not for a crash or a timeout: see `start`.
        """
        return self._add_result(ActionEvent.FAILED, key=key, at=at, clock=clock, comment=comment)

    def command(self) -> ActionCommand:
        """Return what the connector must carry out. Only a try that has started has one.

        A retry gets the same key. A correction gets a new one, because it is a new change.
        """
        if self.status is not ActionStatus.READY:
            raise ActionStateError(f"an action that is {self.status} cannot run")
        if self.log[-1].event is not ActionEvent.STARTED:
            raise ActionStateError("a try must be started and saved before it runs")
        return ActionCommand(
            key=self._key(len(self._versions)),
            source=self.source,
            instance=self.instance,
            action=self.action,
            arguments=self._versions[-1],
        )

    @property
    def _versions(self) -> tuple[Mapping[str, object], ...]:
        return tuple(entry.arguments for entry in self.log if entry.arguments is not None)

    def _key(self, version: int) -> str:
        return f"{self.case_id}:{version}"

    def _results_of(self, key: str) -> tuple[ActionLogEntry, ...]:
        """The expected results of one command."""
        versions = accumulate(entry.arguments is not None for entry in self.log)
        return tuple(
            entry
            for entry, version in zip(self.log, versions, strict=True)
            if entry.event in {ActionEvent.DONE, ActionEvent.FAILED} and self._key(version) == key
        )

    def _add(
        self,
        event: ActionEvent,
        *,
        at: datetime,
        clock: Clock,
        person: str | None = None,
        arguments: Mapping[str, object] | None = None,
        comment: str = "",
    ) -> Self:
        entry = ActionLogEntry(
            event=event, at=at, person=person, arguments=arguments, comment=comment
        )
        refuse_too_large(step_sizes(entry))
        _refuse_future(entry, clock)
        case = self._with(entry)
        if event in _DECISIONS and case.status is ActionStatus.READY:
            # A person must not approve what can never run.
            case._refuse_without_room()
        return case

    def _add_result(
        self,
        event: ActionEvent,
        *,
        key: str,
        at: datetime,
        clock: Clock,
        comment: str,
        receipt: ActionReceipt | None = None,
    ) -> Self:
        now = clock()
        sent_at = _usable_time(at, now)
        last = self.log[-1]
        # Compared with every step of the log, so its old values are hashed only once.
        smaller = receipt and without_old_values(receipt)
        receipt = receipt and smaller and within_its_limit(receipt, smaller)
        comment = storable_comment(comment)
        plain_note = _note_to_check(event, key)
        note_with_time = f"{plain_note} {_note_of_wrong_time(at)}"
        note = plain_note if sent_at is not None else note_with_time
        placed = {
            "at": max(last.at, now if sent_at is None else sent_at),
            "reported_at": sent_at if sent_at is not None and sent_at < last.at else None,
        }
        unexpected = ActionLogEntry(
            event=ActionEvent.UNEXPECTED,
            receipt=smaller,
            comment=_after_note(note, comment),
            **placed,
        )
        problem = self._problem_with(receipt, key, sent_at)
        if (
            any(
                _is_same_result(smaller, comment, sent_at, logged)
                for logged in self._results_of(key)
            )
            or any(
                _is_same_unexpected(smaller, comment, plain_note, logged)
                for logged in self.log
                if sent_at == _sent_at(logged) and not _came_with_wrong_time(logged, plain_note)
            )
            # It can come again when a time that was too far ahead has passed.
            or any(
                _is_same_unexpected(smaller, comment, note_with_time, logged)
                for logged in self.log
            )
            # A result that does fit now is logged, or the case could never be finished.
            or (problem is not None and self._has_item(smaller, key))
        ):
            raise ActionStateError("this result is already in the log")
        if problem is None:
            return self._with(
                ActionLogEntry(event=event, receipt=receipt, comment=comment, **placed)
            )
        follows = "the case stays as it is" if receipt is None else "a person must check it"
        raise UnexpectedResultError(
            f"{problem}, so {follows}. Save the case that comes with this error",
            self._with_unexpected(unexpected, receipt),
        )

    def _problem_with(
        self, receipt: ActionReceipt | None, key: str, sent_at: datetime | None
    ) -> str | None:
        """Say why a result cannot be logged as `done` or `failed`."""
        if key != self._key(len(self._versions)):
            return "the result does not name the current command"
        if sent_at is None:
            return "the result has a time that cannot be right"
        if receipt is not None and not _has_readable_id(receipt):
            return "the result has no readable id"
        # Such as an action that was rejected while it ran.
        if self.status is not ActionStatus.READY:
            return f"a result came in, but the case is {self.status}"
        if any(sent_at == _sent_at(logged) for logged in self._results_of(key)):
            return "the result has the time of an earlier try"
        if self.log[-1].at - sent_at > _CLOCK_DIFFERENCE:
            return "the result came in late, after other steps"
        return None

    def _has_item(self, receipt: ActionReceipt | None, key: str) -> bool:
        """Whether an unexpected result of this command names the same item."""
        return receipt is not None and any(
            _named_command(logged) == _readable_key(key)
            and logged.receipt is not None
            and _is_same_item(receipt, logged.receipt)
            for logged in self.log
        )

    def _with_unexpected(self, smaller: ActionLogEntry, receipt: ActionReceipt | None) -> Self:
        """Add the step with this receipt, or without its old values when there is no room."""
        case = self._with(smaller.model_copy(update={"receipt": receipt}))
        if receipt is None or receipt.previous is None:
            return case
        before, after = self._open_tries().total(), case._open_tries().total()
        if has_room_for_old_values(case, after, belongs_to_a_try=after < before):
            return case
        return self._with(smaller)

    def _open_tries(self) -> Counter[str]:
        """How many tries of each command started and have no result yet."""
        open_tries: Counter[str] = Counter()
        reported: set[tuple[str, datetime]] = set()
        version = 0
        for entry in self.log:
            version += entry.arguments is not None
            key = _named_command(entry) or _readable_key(self._key(version))
            if entry.event is ActionEvent.STARTED:
                open_tries[key] += 1
            elif entry.event in _RESULTS:
                # Only a result of a try gives room back. One with the time of an earlier result
                # can be that result again. Older cases have results without a start.
                if open_tries[key] > 0 and (key, _sent_at(entry)) not in reported:
                    open_tries[key] -= 1
                reported.add((key, _sent_at(entry)))
        return open_tries

    def _refuse_without_room(self) -> None:
        if not has_room_for_a_try(self, self._open_tries().total()):
            raise ActionLimitError(
                f"the case has no room for another try and its result, because it may have at most"
                f" {MAX_STEPS} steps and {MAX_CASE_BYTES} bytes, so close it and propose it again"
            )

    def _has_result_to_check(self) -> bool:
        """Whether an unexpected `done` came in since the last decision."""
        since = takewhile(lambda entry: entry.event not in _DECISIONS, reversed(self.log))
        return self.status is ActionStatus.WAITING_FOR_REVIEW and any(
            entry.event is ActionEvent.UNEXPECTED and entry.receipt is not None for entry in since
        )

    def _with(self, entry: ActionLogEntry) -> Self:
        log = (*self.log, entry)
        _status_after(self.approval, log)
        return self.model_copy(update={"log": log})


class ActionSpec(ReadOnlyModel):
    """An action a pack offers. The connector of its `source` carries it out."""

    name: FieldName
    source: RequiredText
    description: RequiredText
    input_type: type[BaseModel]
    approval: ApprovalMode = ApprovalMode.APPROVE_BEFORE
    only_edits_a_record: StrictBool = False
    easy_to_undo: StrictBool = False

    @model_validator(mode="after")
    def _review_after_is_for_small_changes(self) -> Self:
        small = self.only_edits_a_record and self.easy_to_undo
        if self.approval is ApprovalMode.REVIEW_AFTER and not small:
            raise ValueError(
                "review_after is only for an action that only edits a record and is easy to undo"
            )
        return self

    def check(self, arguments: Mapping[str, object]) -> Mapping[str, object]:
        """Return the arguments ready to store. Raises InputError when they do not fit."""
        checked = check_input(self.input_type, arguments)
        stored = checked.model_dump(mode="json", by_alias=True)
        try:
            _STORABLE.validate_python(stored)
            unchanged = self.input_type.model_validate(stored) == checked
        except ValidationError:
            unchanged = False
        if not unchanged:
            raise InputError({UNKNOWN: "has a value that cannot be shown or stored as it is"})
        return stored

    def propose(
        self,
        *,
        case_id: str,
        instance: str,
        arguments: Mapping[str, object],
        reason: str,
        evidence: tuple[Evidence, ...],
        at: datetime,
        clock: Clock = _utc_now,
    ) -> ActionCase:
        """Start a case. `case_id` must be unique, and `instance` is the one to change.

        The platform supplies both. They never come from the model. Raises InputError when a
        part is too large, and ActionStateError when `at` is more than 5 minutes ahead of `clock`.
        """
        proposed = ActionLogEntry(
            event=ActionEvent.PROPOSED, at=at, arguments=self.check(arguments)
        )
        _refuse_future(proposed, clock)
        case = ActionCase(
            case_id=case_id,
            source=self.source,
            instance=instance,
            action=self.name,
            approval=self.approval,
            reason=reason,
            citations=tuple(item.citation for item in evidence),
            access_labels=frozenset(item.access_label for item in evidence),
            log=(proposed,),
        )
        refuse_too_large(case_sizes(case) | step_sizes(proposed))
        return case


def _refuse_future(entry: ActionLogEntry, clock: Clock) -> None:
    if entry.at - clock() > _CLOCK_DIFFERENCE:
        raise ActionStateError("a step cannot be more than 5 minutes ahead of the clock")


def _usable_time(at: object, now: datetime) -> datetime | None:
    """The time of a result, or None when it is no real time or too far ahead to be right."""
    try:
        sent_at = _UTC_TIME.validate_python(at)
    except ValidationError:
        return None
    return sent_at if sent_at - now <= _CLOCK_DIFFERENCE else None


def _sent_at(logged: ActionLogEntry) -> datetime:
    return logged.reported_at or logged.at


def _readable_key(key: object) -> str:
    return storable_text(key, _MAX_KEY_LENGTH) if isinstance(key, str) else NOT_STORABLE


def _note_to_check(event: ActionEvent, key: object) -> str:
    """Say what came in. It never depends on the case, so the same result is recognised again."""
    start = _NOTE_STARTS[event]
    # As JSON, because a key with a quotation mark could look like another key.
    named = json.dumps(_readable_key(key), ensure_ascii=False)
    return f'{start} It says "{event}" for the command {named}.'


def _note_of_wrong_time(at: object) -> str:
    """The step has the time at which the result came in, so the one that was sent goes here."""
    sent = at.isoformat() if isinstance(at, datetime) else NOT_STORABLE
    return f"{_WRONG_TIME} {sent}."


def _came_with_wrong_time(logged: ActionLogEntry, note: str) -> bool:
    """Whether the time of this step is the one at which the result came in, not its own."""
    return logged.comment.startswith(f"{note} {_WRONG_TIME}")


def _after_note(note: str, comment: str) -> str:
    return f"{note} {storable_text(comment, MAX_COMMENT_LENGTH - len(note) - 1)}".rstrip()


def _named_command(entry: ActionLogEntry) -> str | None:
    """The key that an unexpected result came with, from the note of the platform."""
    found = _NOTE.match(entry.comment) if entry.event is ActionEvent.UNEXPECTED else None
    return None if found is None else json.loads(found[1])


def _has_readable_id(receipt: ActionReceipt) -> bool:
    """Whether a person can see the id. Control characters, invisible ones and spaces are not."""
    return receipt.ref is not None and any(
        category(character)[0] not in "CZ" for character in receipt.ref.source_id
    )


def _is_same_item(new: ActionReceipt, logged: ActionReceipt) -> bool:
    """Whether a receipt says nothing new about a command, given one that is in the log.

    With other old values, and not marked as already done, the action ran a second time. `new` is
    without its old values, and compared by their hash: the room in the case decides whether the
    log has the values themselves.
    """
    if new.ref is None or new.ref != logged.ref:
        return False
    if new.already_done:
        return True
    if _has_unknown_old_values(new) or _has_unknown_old_values(logged):
        return False
    return new.previous_left_out == without_old_values(logged).previous_left_out


def _has_unknown_old_values(receipt: ActionReceipt) -> bool:
    """Whether the old values were left out as a whole, without a hash to compare them by."""
    noted = receipt.values_left_out
    return noted is not None and "previous" in noted.places


def _is_same_result(
    receipt: ActionReceipt | None, comment: str, sent_at: datetime | None, logged: ActionLogEntry
) -> bool:
    """Whether this result was logged as `done` or `failed` before.

    `receipt` is without its old values, and `sent_at` is None for a time that cannot be right.
    """
    if receipt is None or logged.receipt is None:
        return (
            receipt is logged.receipt
            and sent_at == _sent_at(logged)
            # A failure logged before there were limits was not shortened.
            and comment == storable_comment(logged.comment)
        )
    return _is_same_item(receipt, logged.receipt) or (
        sent_at == _sent_at(logged) and receipt == without_old_values(logged.receipt)
    )


def _is_same_unexpected(
    receipt: ActionReceipt | None, comment: str, note: str, logged: ActionLogEntry
) -> bool:
    """Whether this result was logged as unexpected before, with this note of the platform.

    `receipt` is without its old values.
    """
    if logged.event is not ActionEvent.UNEXPECTED or not logged.comment.startswith(note):
        return False
    if receipt is None or logged.receipt is None:
        return receipt is logged.receipt and logged.comment == _after_note(note, comment)
    if _is_same_item(receipt, logged.receipt):
        return True
    # Without a reference, or with unknown old values, only an equal receipt is the same.
    return receipt.ref == logged.receipt.ref and receipt == without_old_values(logged.receipt)


def _check_order(earlier: ActionLogEntry, entry: ActionLogEntry) -> None:
    if entry.at < earlier.at:
        raise ActionStateError("a step cannot be earlier than the one before it")
    if entry.reported_at is None:
        return
    if entry.at != earlier.at:
        raise ActionStateError("an early result must have the time of the step before it")
    is_late = earlier.at - entry.reported_at > _CLOCK_DIFFERENCE
    if is_late and entry.event is not ActionEvent.UNEXPECTED:
        raise ActionStateError("a result that is more than 5 minutes early must be unexpected")


def _status_after(approval: ApprovalMode, log: tuple[ActionLogEntry, ...]) -> ActionStatus:
    if log[0].event is not ActionEvent.PROPOSED:
        raise ActionStateError("the first step must be proposed")
    waits = approval is ApprovalMode.APPROVE_BEFORE
    status = ActionStatus.WAITING_FOR_APPROVAL if waits else ActionStatus.READY
    decided = False
    for earlier, entry in pairwise(log):
        _check_order(earlier, entry)
        decided = decided or entry.event in _DECISIONS
        if status is ActionStatus.READY and entry.event is ActionEvent.DONE:
            status = ActionStatus.FINISHED if decided else ActionStatus.WAITING_FOR_REVIEW
            continue
        if entry.event is ActionEvent.UNEXPECTED and entry.receipt is None:
            continue
        following = _NEXT_STATUS.get((status, entry.event))
        if following is None:
            raise ActionStateError(f"an action that is {status} cannot be {entry.event}")
        status = following
    return status
