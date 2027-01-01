"""The action contract: the platform proposes, a person decides, and every step is logged."""

from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from itertools import pairwise
from types import MappingProxyType
from typing import Annotated, Self
from unicodedata import category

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
from knowledge_platform.core.connector import ActionCommand, ActionReceipt
from knowledge_platform.core.fields import FieldName
from knowledge_platform.core.items import Integer, Number, RequiredText, Text, UtcDatetime
from knowledge_platform.core.json_data import JsonObject, freeze
from knowledge_platform.core.retrieval import AccessLabels, Citation, Evidence
from knowledge_platform.core.tools import UNKNOWN, InputError, check_input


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
    DONE = "done"
    FAILED = "failed"


_DECISIONS = frozenset({ActionEvent.APPROVED, ActionEvent.REJECTED, ActionEvent.CORRECTED})
_RESULTS = frozenset({ActionEvent.DONE, ActionEvent.FAILED})
_WITH_ARGUMENTS = frozenset({ActionEvent.PROPOSED, ActionEvent.CORRECTED})

# DONE is missing: where it leads depends on whether a person has decided yet.
_NEXT_STATUS = MappingProxyType(
    {
        (ActionStatus.WAITING_FOR_APPROVAL, ActionEvent.APPROVED): ActionStatus.READY,
        (ActionStatus.WAITING_FOR_APPROVAL, ActionEvent.CORRECTED): ActionStatus.READY,
        (ActionStatus.WAITING_FOR_APPROVAL, ActionEvent.REJECTED): ActionStatus.REJECTED,
        (ActionStatus.READY, ActionEvent.FAILED): ActionStatus.READY,
        (ActionStatus.READY, ActionEvent.REJECTED): ActionStatus.REJECTED,
        (ActionStatus.WAITING_FOR_REVIEW, ActionEvent.APPROVED): ActionStatus.FINISHED,
        (ActionStatus.WAITING_FOR_REVIEW, ActionEvent.CORRECTED): ActionStatus.READY,
    }
)


class ActionLogEntry(ReadOnlyModel):
    """One step.

    `person` is set for decisions, `arguments` when they were set or changed, and `receipt` when
    the action was carried out. `reported_at` is set for a result that came in with a time before
    the last step, because the clocks of two machines differ. `at` is then the time of that last
    step.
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
        if (self.event is ActionEvent.DONE) != (self.receipt is not None):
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
        if freeze(checked) == self._versions[-1]:
            raise ActionStateError("the arguments are the same, so approve instead")
        return self._add(
            ActionEvent.CORRECTED,
            at=at,
            clock=clock,
            person=person,
            arguments=checked,
            comment=comment,
        )

    def done(
        self,
        receipt: ActionReceipt,
        *,
        at: datetime,
        comment: str = "",
        clock: Clock = _utc_now,
    ) -> Self:
        """Log that the action ran. `at` may be up to 5 minutes before the last step."""
        return self._add(ActionEvent.DONE, at=at, clock=clock, receipt=receipt, comment=comment)

    def failed(self, *, at: datetime, comment: str, clock: Clock = _utc_now) -> Self:
        """Log that the action did not run. `at` may be up to 5 minutes before the last step."""
        return self._add(ActionEvent.FAILED, at=at, clock=clock, comment=comment)

    def command(self) -> ActionCommand:
        """Return what the connector must carry out. Only an action that is ready has one.

        A retry gets the same key. A correction gets a new one, because it is a new change.
        """
        if self.status is not ActionStatus.READY:
            raise ActionStateError(f"an action that is {self.status} cannot run")
        return ActionCommand(
            key=f"{self.case_id}:{len(self._versions)}",
            source=self.source,
            instance=self.instance,
            action=self.action,
            arguments=self._versions[-1],
        )

    @property
    def _versions(self) -> tuple[Mapping[str, object], ...]:
        return tuple(entry.arguments for entry in self.log if entry.arguments is not None)

    def _add(
        self,
        event: ActionEvent,
        *,
        at: datetime,
        clock: Clock,
        person: str | None = None,
        arguments: Mapping[str, object] | None = None,
        receipt: ActionReceipt | None = None,
        comment: str = "",
    ) -> Self:
        entry = ActionLogEntry(
            event=event,
            at=at,
            person=person,
            arguments=arguments,
            receipt=receipt,
            comment=comment,
        )
        _refuse_future(entry, clock)
        if event in _RESULTS and any(_is_same_result(entry, logged) for logged in self.log):
            raise ActionStateError("this result is already in the log")
        last = self.log[-1]
        if event in _RESULTS and entry.at < last.at:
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

        The platform supplies both. They never come from the model. Raises ActionStateError when
        `at` is more than 5 minutes ahead of `clock`.
        """
        proposed = ActionLogEntry(
            event=ActionEvent.PROPOSED, at=at, arguments=self.check(arguments)
        )
        _refuse_future(proposed, clock)
        return ActionCase(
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


def _refuse_future(entry: ActionLogEntry, clock: Clock) -> None:
    if entry.at - clock() > _CLOCK_DIFFERENCE:
        raise ActionStateError("a step cannot be more than 5 minutes ahead of the clock")


def _is_same_result(new: ActionLogEntry, logged: ActionLogEntry) -> bool:
    """Whether `new` was delivered before. It could close a case that was corrected since."""
    return (
        new.event is logged.event
        and new.at == (logged.reported_at or logged.at)
        and new.receipt == logged.receipt
        # The receipt tells two done steps apart. A failed step has only its comment.
        and (new.event is ActionEvent.DONE or new.comment == logged.comment)
    )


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
