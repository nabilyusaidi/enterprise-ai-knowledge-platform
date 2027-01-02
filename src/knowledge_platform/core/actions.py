"""The action contract: the platform proposes, a person decides, and every step is logged."""

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from hashlib import sha256
from itertools import accumulate, pairwise
from types import MappingProxyType
from typing import Annotated, NamedTuple, Self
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

from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.connector import (
    MAX_RECEIPT_BYTES_BESIDE_PREVIOUS,
    NOT_STORABLE,
    ActionCommand,
    ActionReceipt,
    LeftOut,
    storable_text,
)
from knowledge_platform.core.fields import FieldName
from knowledge_platform.core.items import Integer, Number, RequiredText, Text, UtcDatetime
from knowledge_platform.core.json_data import JsonObject, freeze, thaw
from knowledge_platform.core.retrieval import AccessLabels, Citation, Evidence
from knowledge_platform.core.tools import UNKNOWN, InputError, check_input

# The limits of a saved action, also listed in docs/interfaces.md. They apply to a new proposal and
# a new step only, so a stored case that is larger still loads.
# The limits of a comment and of `previous` also decide how a result is made smaller. With another
# value, a result that was made smaller before the change is not recognised when it is sent again,
# and a person then has to check it. For the comment this is so for failed results only, because a
# done result is recognised by its receipt.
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
# Of a whole case. Checked before a try starts, never for a result: see `ActionCase.start`.
MAX_STEPS = 100
MAX_CASE_BYTES = 4_000_000

# Texts are stored in UTF-8, so a character takes up to 4 bytes.
_MAX_COMMENT_BYTES = 4 * MAX_COMMENT_LENGTH
_MAX_RESULT_BYTES = MAX_PREVIOUS_BYTES + MAX_RECEIPT_BYTES_BESIDE_PREVIOUS + _MAX_COMMENT_BYTES
# A decision that closes a case has no arguments.
_MAX_CLOSING_BYTES = MAX_PERSON_BYTES + _MAX_COMMENT_BYTES
# More than the columns of a fixed kind take in a row: numbers, times, event, status and mode.
_ROW_BYTES = 200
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
_STORABLE = TypeAdapter[dict[str, object]](dict[VisibleText, _Storable])


class ActionStateError(Exception):
    """The step is not allowed at this point, for example running a rejected action."""


class ActionLimitError(ActionStateError):
    """The case has no room for another try. A person has to close it and propose it again."""


class UnexpectedResultError(ActionStateError):
    """A result that does not fit the case, so a person must check it.

    `case` has the result as its last step, and waits for a person. The caller saves it, or nobody
    can see that the action ran.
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

# DONE is missing: where it leads depends on whether a person has decided yet.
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


class ActionLogEntry(ReadOnlyModel):
    """One step.

    `person` is set for decisions, `arguments` when they were set or changed, and `receipt` when
    the action was carried out. An unexpected result has a receipt when one came with it.
    `reported_at` is set for a result that came in with a time before the last step, because the
    clocks of two machines differ. `at` is then the time of that last step.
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

    Every new step is compared with `clock`, the platform's own, and refused when it is more than
    5 minutes ahead. Loading a stored case never looks at the clock.

    A decision that is too large raises InputError. A result is never refused for its size, because
    the action already ran: what is too large is shortened or left out, and the step says so.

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
        runs_again = (
            self.status is ActionStatus.WAITING_FOR_REVIEW
            and self.log[-1].event is ActionEvent.UNEXPECTED
        )
        if freeze(checked) == self._versions[-1] and not runs_again:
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
        decision after it, or with those of earlier tries that have no result yet. This holds as
        long as every result has a start of its own: a result itself is never refused for a limit.
        """
        if self.status is not ActionStatus.READY:
            raise ActionStateError(f"an action that is {self.status} cannot run")
        _refuse_without_room(self)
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
        """Log that the action ran. `at` may be up to 5 minutes before the last step.

        `key` is the one of the command that ran. Every try sends its own time. Raises
        UnexpectedResultError for a result that breaks either rule, or that came when the case was
        closed already. The case in that error must be saved.
        """
        return self._add_result(
            ActionEvent.DONE, key=key, at=at, clock=clock, receipt=receipt, comment=comment
        )

    def failed(self, *, key: str, at: datetime, comment: str, clock: Clock = _utc_now) -> Self:
        """Log that the action did not run. The rules for `key` and `at` are those of `done`."""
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
        _refuse_too_large(_step_sizes(entry))
        case = self._with(entry, clock)
        if event in _DECISIONS and case.status is ActionStatus.READY:
            # A person must not approve what can never run.
            _refuse_without_room(case)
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
        entry = _made_smaller(
            ActionLogEntry(event=event, at=at, receipt=receipt, comment=_storable_comment(comment))
        )
        unexpected = entry.model_copy(
            update={
                "event": ActionEvent.UNEXPECTED,
                "comment": _comment_to_check(event, key, comment),
            }
        )
        earlier = self._results_of(key)
        if any(_is_same_result(entry, logged) for logged in earlier) or any(
            _is_same_result(unexpected, logged, note=_note_to_check(event, key))
            for logged in self.log
        ):
            raise ActionStateError("this result is already in the log")
        problem = self._problem_with(entry, key, earlier)
        if problem is None:
            return self._with(entry, clock)
        raise UnexpectedResultError(
            f"{problem}, so a person must check it", self._with(unexpected, clock)
        )

    def _problem_with(
        self, result: ActionLogEntry, key: str, earlier: tuple[ActionLogEntry, ...]
    ) -> str | None:
        if key != self._key(len(self._versions)):
            return "the result does not name the current command"
        if any(result.at == _sent_at(logged) for logged in earlier):
            return "the result has the time of an earlier try"
        if self.status is ActionStatus.READY or any(
            logged.event is ActionEvent.DONE for logged in earlier
        ):
            return None
        # Such as an action that was rejected while it ran. A failure matters only to a person who
        # has to decide still.
        if result.event is ActionEvent.DONE or self.status is ActionStatus.WAITING_FOR_REVIEW:
            return f"a result came in, but the case is {self.status}"
        return None

    def _with(self, entry: ActionLogEntry, clock: Clock) -> Self:
        _refuse_future(entry, clock)
        last = self.log[-1]
        if entry.event in _RESULTS and entry.at < last.at:
            entry = entry.model_copy(update={"at": last.at, "reported_at": entry.at})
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
        _refuse_too_large(_case_sizes(case) | _step_sizes(proposed))
        return case


class _Size(NamedTuple):
    found: int
    limit: int
    unit: str


def _case_sizes(case: ActionCase) -> dict[str, _Size]:
    return {
        "case_id": _Size(len(case.case_id.encode()), MAX_CASE_ID_BYTES, "bytes"),
        "source": _Size(len(case.source.encode()), MAX_SOURCE_BYTES, "bytes"),
        "instance": _Size(len(case.instance.encode()), MAX_INSTANCE_BYTES, "bytes"),
        "reason": _Size(len(case.reason), MAX_REASON_LENGTH, "characters"),
        "citations": _Size(len(case.citations), MAX_CITATIONS, "items"),
        "access_labels": _Size(len(case.access_labels), MAX_ACCESS_LABELS, "items"),
    }


def _step_sizes(entry: ActionLogEntry) -> dict[str, _Size]:
    arguments = "" if entry.arguments is None else _stored_json(entry.arguments)
    return {
        "person": _Size(len((entry.person or "").encode()), MAX_PERSON_BYTES, "bytes"),
        "comment": _Size(len(entry.comment), MAX_COMMENT_LENGTH, "characters"),
        "arguments": _Size(len(arguments), MAX_ARGUMENTS_BYTES, "bytes"),
    }


def _refuse_too_large(sizes: Mapping[str, _Size]) -> None:
    problems = {
        name: f"has more than {size.limit} {size.unit}"
        for name, size in sizes.items()
        if size.found > size.limit
    }
    if problems:
        raise InputError(problems)


def _stored_json(value: object) -> str:
    """The JSON in the size the database stores it. It is ASCII, so its length is in bytes."""
    return json.dumps(thaw(value), sort_keys=True)


def _stored_bytes(case: ActionCase) -> int:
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


def _refuse_without_room(case: ActionCase) -> None:
    """Refuse a new try unless everything that can follow it fits too.

    That is the start, a result and the decision after it for each try without a result, and a
    person who rejects the case meanwhile.
    """
    tries = 1 + _tries_without_result(case.log)
    new_steps = 1 + 2 * tries + 1
    new_bytes = (
        new_steps * _row_bytes(case)
        + tries * (_MAX_RESULT_BYTES + _MAX_CLOSING_BYTES)
        + _MAX_CLOSING_BYTES
    )
    if len(case.log) + new_steps > MAX_STEPS or _stored_bytes(case) + new_bytes > MAX_CASE_BYTES:
        raise ActionLimitError(
            f"the case has no room for another try and its result, because it may have at most"
            f" {MAX_STEPS} steps and {MAX_CASE_BYTES} bytes, so close it and propose it again"
        )


def _tries_without_result(log: tuple[ActionLogEntry, ...]) -> int:
    count = 0
    for entry in log:
        if entry.event is ActionEvent.STARTED:
            count += 1
        elif entry.event in _RESULTS:
            # A case from before tries were logged has results only.
            count = max(0, count - 1)
    return count


def _note_to_check(event: ActionEvent, key: object) -> str:
    """Say what came in. It never depends on the case, so the same result is recognised again."""
    named = storable_text(key, _MAX_KEY_LENGTH) if isinstance(key, str) else NOT_STORABLE
    return f'A person must check this result. It says "{event}" for the command "{named}".'


def _comment_to_check(event: ActionEvent, key: object, comment: object) -> str:
    note = _note_to_check(event, key)
    if not isinstance(comment, str):
        return f"{note} {NOT_STORABLE}"
    kept = storable_text(comment, MAX_COMMENT_LENGTH - len(note) - 1)
    return f"{note} {kept}" if kept else note


def _made_smaller(result: ActionLogEntry) -> ActionLogEntry:
    """Return the result with every part within its limit. A second time changes nothing."""
    receipt = result.receipt and _without_large_previous(result.receipt)
    return result.model_copy(
        update={"receipt": receipt, "comment": _storable_comment(result.comment)}
    )


def _storable_comment(comment: object) -> str:
    """The comment of a result is often the text of an error, so it can hold anything."""
    if not isinstance(comment, str):
        return NOT_STORABLE
    return storable_text(comment, MAX_COMMENT_LENGTH)


def _without_large_previous(receipt: ActionReceipt) -> ActionReceipt:
    if receipt.previous is None:
        return receipt
    stored = _stored_json(receipt.previous)
    if len(stored) <= MAX_PREVIOUS_BYTES:
        return receipt
    left_out = LeftOut(size_bytes=len(stored), sha256=sha256(stored.encode()).hexdigest())
    return receipt.model_copy(update={"previous": None, "previous_left_out": left_out})


def _refuse_future(entry: ActionLogEntry, clock: Clock) -> None:
    if entry.at - clock() > _CLOCK_DIFFERENCE:
        raise ActionStateError("a step cannot be more than 5 minutes ahead of the clock")


def _sent_at(logged: ActionLogEntry) -> datetime:
    return logged.reported_at or logged.at


def _is_same_result(new: ActionLogEntry, logged: ActionLogEntry, *, note: str = "") -> bool:
    """Whether `new` was delivered before. Logging it twice could reopen or close a case."""
    if new.event is not logged.event or new.at != _sent_at(logged):
        return False
    # `new` was made smaller. A result logged before there were limits was not.
    logged = _made_smaller(logged)
    if new.receipt is None:
        return logged.receipt is None and new.comment == logged.comment
    # The receipt tells two results apart. Of the comment only the note of the platform counts.
    return new.receipt == logged.receipt and logged.comment.startswith(note)


def _check_order(earlier: ActionLogEntry, entry: ActionLogEntry) -> None:
    if entry.at < earlier.at:
        raise ActionStateError("a step cannot be earlier than the one before it")
    if entry.reported_at is None:
        return
    if entry.at != earlier.at:
        raise ActionStateError("an early result must have the time of the step before it")
    if earlier.at - entry.reported_at > _CLOCK_DIFFERENCE:
        raise ActionStateError(
            "a result cannot be more than 5 minutes earlier than the step before it"
        )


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
        following = _NEXT_STATUS.get((status, entry.event))
        if following is None:
            raise ActionStateError(f"an action that is {status} cannot be {entry.event}")
        status = following
    return status
