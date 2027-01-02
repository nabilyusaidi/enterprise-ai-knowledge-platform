import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from attached_errors import text_of_error_and_attached
from pydantic import BaseModel, Field, SecretStr, ValidationError

from knowledge_platform.core import (
    ActionCase,
    ActionEvent,
    ActionLimitError,
    ActionReceipt,
    ActionSpec,
    ActionStateError,
    ActionStatus,
    ApprovalMode,
    InputError,
    Record,
    RecordEvidence,
    SourceRef,
    UnexpectedResultError,
    actions,
)
from knowledge_platform.core.actions import (
    MAX_ACCESS_LABELS,
    MAX_ARGUMENTS_BYTES,
    MAX_CASE_BYTES,
    MAX_CASE_ID_BYTES,
    MAX_CITATIONS,
    MAX_COMMENT_LENGTH,
    MAX_INSTANCE_BYTES,
    MAX_PERSON_BYTES,
    MAX_PREVIOUS_BYTES,
    MAX_REASON_LENGTH,
    MAX_SOURCE_BYTES,
    MAX_STEPS,
)

type Clock = Callable[[], datetime]

NOW = datetime(2026, 12, 24, 3, 0, tzinfo=UTC)
LIMIT = timedelta(minutes=5)
MICROSECOND = timedelta(microseconds=1)


def found(label: str) -> RecordEvidence:
    return RecordEvidence(
        record=Record(
            ref=SourceRef(source="wazuh", instance="lab", source_id="1767236400.1"),
            kind="alert",
            title="SSH brute force",
            access_label=label,
            occurred_at=NOW,
        )
    )


EVIDENCE = found("soc")
TICKET = SourceRef(source="tickets", instance="lab", source_id="42")
RECEIPT = ActionReceipt(ref=TICKET, already_done=False, previous={"category": "software"})


class TicketInput(BaseModel):
    subject: str
    tags: list[str] = []


class CategoryInput(BaseModel):
    category: str


CREATE_TICKET = ActionSpec(
    name="create_ticket", source="tickets", description="Opens a ticket", input_type=TicketInput
)
SET_CATEGORY = ActionSpec(
    name="set_category",
    source="tickets",
    description="Sets a ticket's category",
    input_type=CategoryInput,
    approval=ApprovalMode.REVIEW_AFTER,
    only_edits_a_record=True,
    easy_to_undo=True,
)


# The keys of the first command of `ticket_case` and of `category_case`, and of a corrected one.
TICKET_KEY = "case-1:1"
KEY = "case-2:1"
SECOND_KEY = "case-2:2"

PROPOSAL = {
    "case_id": "case-1",
    "instance": "lab",
    "arguments": {"subject": "SSH attack"},
    "reason": "Login succeeded after failures",
    "evidence": (EVIDENCE,),
}


def ticket_case(*, at: datetime = NOW, clock: Clock = lambda: NOW) -> ActionCase:
    return CREATE_TICKET.propose(**PROPOSAL, at=at, clock=clock)


def category_case() -> ActionCase:
    return SET_CATEGORY.propose(
        case_id="case-2",
        instance="lab",
        arguments={"category": "network"},
        reason="Mentions VPN",
        evidence=(EVIDENCE,),
        at=NOW,
    )


def test_approve_before_is_the_default() -> None:
    assert CREATE_TICKET.approval is ApprovalMode.APPROVE_BEFORE


@pytest.mark.parametrize(
    ("only_edits_a_record", "easy_to_undo"), [(True, False), (False, True), (False, False)]
)
def test_review_after_needs_a_small_change_that_is_easy_to_undo(
    only_edits_a_record: bool, easy_to_undo: bool
) -> None:
    with pytest.raises(ValidationError, match="review_after"):
        ActionSpec(
            name="block_ip",
            source="firewall",
            description="Blocks an address",
            input_type=TicketInput,
            approval=ApprovalMode.REVIEW_AFTER,
            only_edits_a_record=only_edits_a_record,
            easy_to_undo=easy_to_undo,
        )


def test_approve_before_waits_for_a_person() -> None:
    case = ticket_case()

    assert case.status is ActionStatus.WAITING_FOR_APPROVAL
    with pytest.raises(ActionStateError):
        case.command()
    with pytest.raises(ActionStateError):
        case.done(RECEIPT, key=TICKET_KEY, at=NOW)


def test_approved_action_runs_and_finishes() -> None:
    approved = ticket_case().approve(person="user-7", at=NOW)

    assert approved.status is ActionStatus.READY
    assert approved.start(at=NOW).command().arguments["subject"] == "SSH attack"
    assert approved.done(RECEIPT, key=TICKET_KEY, at=NOW).status is ActionStatus.FINISHED


def test_rejected_action_never_runs() -> None:
    rejected = ticket_case().reject(person="user-7", at=NOW, comment="Known test")

    assert rejected.status is ActionStatus.REJECTED
    with pytest.raises(ActionStateError):
        rejected.command()
    with pytest.raises(ActionStateError):
        rejected.approve(person="user-7", at=NOW)


def test_correction_before_running_replaces_the_arguments() -> None:
    corrected = ticket_case().correct(
        CREATE_TICKET, person="user-7", at=NOW, arguments={"subject": "SSH attack on web-1"}
    )

    assert corrected.status is ActionStatus.READY
    assert corrected.start(at=NOW).command().arguments["subject"] == "SSH attack on web-1"


def test_review_after_runs_first_and_then_waits_for_a_person() -> None:
    case = category_case()

    assert case.status is ActionStatus.READY
    ran = case.done(RECEIPT, key=KEY, at=NOW)
    assert ran.status is ActionStatus.WAITING_FOR_REVIEW
    assert ran.approve(person="user-7", at=NOW).status is ActionStatus.FINISHED


def test_review_after_correction_runs_again_as_a_new_command() -> None:
    ran = category_case().done(RECEIPT, key=KEY, at=NOW)

    corrected = ran.correct(
        SET_CATEGORY, person="user-7", at=NOW, arguments={"category": "hardware"}
    )

    assert corrected.status is ActionStatus.READY
    started = corrected.start(at=NOW)
    assert started.command().arguments == {"category": "hardware"}
    assert started.command().key == SECOND_KEY
    assert category_case().start(at=NOW).command().key == KEY
    assert (
        corrected.done(RECEIPT, key=SECOND_KEY, at=NOW + timedelta(seconds=1)).status
        is ActionStatus.FINISHED
    )


def test_an_action_that_already_ran_is_corrected_not_rejected() -> None:
    with pytest.raises(ActionStateError):
        category_case().done(RECEIPT, key=KEY, at=NOW).reject(person="user-7", at=NOW)


def test_failed_action_keeps_its_key_for_the_retry() -> None:
    approved = ticket_case().approve(person="user-7", at=NOW)

    started = approved.start(at=NOW)
    failed = started.failed(key=TICKET_KEY, at=NOW, comment="Timed out")

    assert failed.status is ActionStatus.READY
    assert failed.start(at=NOW).command() == started.command()


def test_log_keeps_every_step_with_who_when_and_what_changed() -> None:
    later = NOW + timedelta(minutes=5)

    case = (
        ticket_case()
        .correct(CREATE_TICKET, person="user-7", at=later, arguments={"subject": "New"})
        .done(RECEIPT, key="case-1:2", at=later)
    )

    assert [(entry.event, entry.person, entry.at) for entry in case.log] == [
        (ActionEvent.PROPOSED, None, NOW),
        (ActionEvent.CORRECTED, "user-7", later),
        (ActionEvent.DONE, None, later),
    ]
    assert [entry.arguments and entry.arguments["subject"] for entry in case.log] == [
        "SSH attack",
        "New",
        None,
    ]
    assert case.log[-1].receipt == RECEIPT


def test_a_step_does_not_change_the_earlier_case() -> None:
    case = ticket_case()

    case.approve(person="user-7", at=NOW)

    assert len(case.log) == 1


@pytest.mark.parametrize("arguments", [{}, {"subject": 1}, {"subject": "x", "extra": 1}])
def test_wrong_arguments_are_rejected(arguments: dict[str, object]) -> None:
    with pytest.raises(InputError):
        CREATE_TICKET.propose(
            case_id="case-1",
            instance="lab",
            arguments=arguments,
            reason="r",
            evidence=(EVIDENCE,),
            at=NOW,
        )
    with pytest.raises(InputError):
        ticket_case().correct(CREATE_TICKET, person="user-7", at=NOW, arguments=arguments)


def test_correction_needs_the_spec_of_the_same_action() -> None:
    with pytest.raises(ValueError, match="create_ticket"):
        ticket_case().correct(
            SET_CATEGORY, person="user-7", at=NOW, arguments={"category": "network"}
        )


def test_proposal_needs_evidence() -> None:
    with pytest.raises(ValidationError, match="citations"):
        CREATE_TICKET.propose(
            case_id="case-1",
            instance="lab",
            arguments={"subject": "x"},
            reason="r",
            evidence=(),
            at=NOW,
        )


def test_decision_needs_a_person() -> None:
    with pytest.raises(ValidationError, match="person"):
        ticket_case().approve(person=" ", at=NOW)


def test_stored_case_with_an_impossible_history_is_rejected() -> None:
    stored = ticket_case().model_dump(mode="json")
    done = {
        "event": "done",
        "at": NOW.isoformat(),
        "receipt": RECEIPT.model_dump(mode="json"),
    }

    with pytest.raises(ValidationError, match="done"):
        ActionCase.model_validate_json(json.dumps({**stored, "log": [*stored["log"], done]}))


def test_case_survives_a_json_round_trip() -> None:
    case = ticket_case().approve(person="user-7", at=NOW)

    assert ActionCase.model_validate_json(case.model_dump_json()) == case


def test_approved_arguments_cannot_be_changed() -> None:
    case = CREATE_TICKET.propose(
        case_id="case-1",
        instance="lab",
        arguments={"subject": "x", "tags": ["a"]},
        reason="r",
        evidence=(EVIDENCE,),
        at=NOW,
    ).approve(person="user-7", at=NOW)
    case = case.start(at=NOW)

    with pytest.raises(AttributeError):
        case.command().arguments["tags"].append("b")  # type: ignore[union-attr]

    assert case.command().arguments["tags"] == ("a",)


def test_case_shows_the_target_the_evidence_and_who_may_see_it() -> None:
    case = ticket_case()

    assert (case.source, case.instance) == ("tickets", "lab")
    assert case.citations == (EVIDENCE.citation,)
    assert case.access_labels == {"soc"}
    command = case.approve(person="user-7", at=NOW).start(at=NOW).command()
    assert (command.source, command.instance) == ("tickets", "lab")


def test_an_action_that_keeps_failing_can_be_stopped() -> None:
    failing = (
        ticket_case()
        .approve(person="user-7", at=NOW)
        .failed(key=TICKET_KEY, at=NOW, comment="Refused")
    )

    assert failing.reject(person="user-7", at=NOW).status is ActionStatus.REJECTED


def test_time_cannot_go_backwards() -> None:
    with pytest.raises(ActionStateError, match="earlier"):
        ticket_case().approve(person="user-7", at=NOW - timedelta(seconds=1))


DECISIONS: list[Callable[[ActionCase, datetime], ActionCase]] = [
    lambda case, at: case.approve(person="user-7", at=at),
    lambda case, at: case.reject(person="user-7", at=at),
    lambda case, at: case.correct(
        CREATE_TICKET, person="user-7", at=at, arguments={"subject": "New"}
    ),
]
RESULTS: list[Callable[[ActionCase, datetime], ActionCase]] = [
    lambda case, at: case.done(RECEIPT, key=TICKET_KEY, at=at),
    lambda case, at: case.failed(key=TICKET_KEY, at=at, comment="Timed out"),
]


@pytest.mark.parametrize("decide", DECISIONS)
def test_a_decision_is_never_earlier_than_the_last_step(
    decide: Callable[[ActionCase, datetime], ActionCase],
) -> None:
    with pytest.raises(ActionStateError, match="earlier"):
        decide(ticket_case(), NOW - MICROSECOND)


@pytest.mark.parametrize("report", RESULTS)
@pytest.mark.parametrize("early", [MICROSECOND, timedelta(seconds=1), LIMIT])
def test_an_early_result_keeps_the_order_and_the_reported_time(
    report: Callable[[ActionCase, datetime], ActionCase], early: timedelta
) -> None:
    case = report(ticket_case().approve(person="user-7", at=NOW), NOW - early)

    assert (case.log[-1].at, case.log[-1].reported_at) == (NOW, NOW - early)
    assert ActionCase.model_validate_json(case.model_dump_json()) == case


@pytest.mark.parametrize("report", RESULTS)
def test_a_result_that_is_too_early_is_refused(
    report: Callable[[ActionCase, datetime], ActionCase],
) -> None:
    approved = ticket_case().approve(person="user-7", at=NOW)

    with pytest.raises(ActionStateError, match="more than 5 minutes earlier"):
        report(approved, NOW - LIMIT - MICROSECOND)


@pytest.mark.parametrize("report", RESULTS)
def test_a_result_in_order_has_no_second_time(
    report: Callable[[ActionCase, datetime], ActionCase],
) -> None:
    case = report(ticket_case().approve(person="user-7", at=NOW), NOW)

    assert case.log[-1].reported_at is None


def test_early_results_do_not_add_up_past_the_limit() -> None:
    failed = (
        ticket_case()
        .approve(person="user-7", at=NOW)
        .failed(key=TICKET_KEY, at=NOW - LIMIT, comment="Timed out")
    )

    with pytest.raises(ActionStateError, match="more than 5 minutes earlier"):
        failed.done(RECEIPT, key=TICKET_KEY, at=NOW - LIMIT - MICROSECOND)


def _corrected(ran: ActionCase) -> ActionCase:
    return ran.correct(
        SET_CATEGORY,
        person="user-7",
        at=NOW + timedelta(minutes=2),
        arguments={"category": "hardware"},
    )


@pytest.mark.parametrize("early", [timedelta(0), timedelta(seconds=1)])
def test_a_result_delivered_again_does_not_close_a_corrected_case(early: timedelta) -> None:
    corrected = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW - early))

    with pytest.raises(ActionStateError, match="already in the log"):
        corrected.done(RECEIPT, key=KEY, at=NOW - early, comment="Sent again")

    assert corrected.status is ActionStatus.READY


@pytest.mark.parametrize("early", [timedelta(0), timedelta(seconds=1)])
def test_a_failure_delivered_again_is_not_logged_for_a_corrected_case(early: timedelta) -> None:
    failed = category_case().failed(key=KEY, at=NOW - early, comment="Timed out")
    corrected = _corrected(failed.done(RECEIPT, key=KEY, at=NOW + MICROSECOND))

    with pytest.raises(ActionStateError, match="already in the log"):
        corrected.failed(key=KEY, at=NOW - early, comment="Timed out")


def test_a_failure_with_the_time_and_comment_of_the_approval_is_logged() -> None:
    approved = ticket_case().approve(person="user-7", at=NOW, comment="Second try")

    assert (
        approved.failed(key=TICKET_KEY, at=NOW, comment="Second try").log[-1].event
        is ActionEvent.FAILED
    )


def test_the_result_of_another_command_may_be_equal_to_an_earlier_one() -> None:
    corrected = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW))

    assert corrected.done(RECEIPT, key=SECOND_KEY, at=NOW).status is ActionStatus.FINISHED


STEPS: list[Callable[[datetime, Clock], ActionCase]] = [
    lambda at, clock: ticket_case(at=at, clock=clock),
    lambda at, clock: ticket_case().approve(person="user-7", at=at, clock=clock),
    lambda at, clock: ticket_case().reject(person="user-7", at=at, clock=clock),
    lambda at, clock: ticket_case().correct(
        CREATE_TICKET, person="user-7", at=at, arguments={"subject": "New"}, clock=clock
    ),
    lambda at, clock: category_case().done(RECEIPT, key=KEY, at=at, clock=clock),
    lambda at, clock: category_case().failed(key=KEY, at=at, comment="Timed out", clock=clock),
]


@pytest.mark.parametrize("take_step", STEPS)
def test_a_step_may_be_a_little_ahead_of_the_clock(
    take_step: Callable[[datetime, Clock], ActionCase],
) -> None:
    assert take_step(NOW + LIMIT, lambda: NOW).log[-1].at == NOW + LIMIT


@pytest.mark.parametrize("take_step", STEPS)
def test_a_step_too_far_ahead_of_the_clock_is_refused(
    take_step: Callable[[datetime, Clock], ActionCase],
) -> None:
    with pytest.raises(ActionStateError, match="ahead of the clock"):
        take_step(NOW + LIMIT + MICROSECOND, lambda: NOW)


@pytest.mark.parametrize(
    ("case", "take_step"),
    [
        (ticket_case(), lambda _, at: CREATE_TICKET.propose(**PROPOSAL, at=at)),
        *((ticket_case(), decide) for decide in DECISIONS),
        *((ticket_case().approve(person="user-7", at=NOW), report) for report in RESULTS),
    ],
)
def test_the_clock_of_the_machine_is_used_when_none_is_given(
    case: ActionCase, take_step: Callable[[ActionCase, datetime], ActionCase]
) -> None:
    now = datetime.now(UTC)

    assert take_step(case, now).log[-1].at == now
    with pytest.raises(ActionStateError, match="ahead of the clock"):
        take_step(case, now + timedelta(days=36500))


def test_a_stored_case_loads_after_the_clock_was_set_back() -> None:
    future = datetime.now(UTC) + timedelta(days=365)
    case = ticket_case(at=future, clock=lambda: future)

    assert ActionCase.model_validate_json(case.model_dump_json()) == case


def _stored_with_last_step(**changes: object) -> str:
    stored = (
        ticket_case()
        .approve(person="user-7", at=NOW)
        .failed(key=TICKET_KEY, at=NOW, comment="Timed out")
        .model_dump(mode="json")
    )
    *before, last = stored["log"]
    return json.dumps({**stored, "log": [*before, {**last, **changes}]})


def test_a_case_stored_without_a_reported_time_still_loads() -> None:
    stored = json.loads(_stored_with_last_step())
    for entry in stored["log"]:
        del entry["reported_at"]

    assert ActionCase.model_validate_json(json.dumps(stored)).log[-1].reported_at is None


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"reported_at": NOW.isoformat()}, "before the time of the step"),
        ({"reported_at": (NOW - LIMIT - MICROSECOND).isoformat()}, "more than 5 minutes"),
        (
            {
                "at": (NOW + MICROSECOND).isoformat(),
                "reported_at": (NOW - MICROSECOND).isoformat(),
            },
            "time of the step before",
        ),
        (
            {
                "event": "rejected",
                "person": "user-7",
                "reported_at": (NOW - MICROSECOND).isoformat(),
            },
            "belongs to a result",
        ),
    ],
)
def test_an_impossible_reported_time_is_rejected(changes: dict[str, str], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ActionCase.model_validate_json(_stored_with_last_step(**changes))


def test_correction_must_change_something() -> None:
    with pytest.raises(ActionStateError, match="same"):
        ticket_case().correct(
            CREATE_TICKET, person="user-7", at=NOW, arguments={"subject": "SSH attack"}
        )


@pytest.mark.parametrize(
    "subject", ["a\x00b", "\ud800", "pay\u202egnp", "hidden\u200btext", "tag\U000e0041"]
)
def test_text_that_displays_differently_or_cannot_be_stored_is_rejected(subject: str) -> None:
    with pytest.raises(InputError):
        CREATE_TICKET.check({"subject": subject})


def test_line_breaks_and_tabs_are_allowed() -> None:
    assert CREATE_TICKET.check({"subject": "one\n\ttwo"})["subject"] == "one\n\ttwo"


class UnusualInput(BaseModel):
    score: float = 0.0
    count: int = 0
    token: SecretStr = SecretStr("")
    ticket_id: str = Field(default="", alias="ticketId")


UNUSUAL = ActionSpec(
    name="unusual", source="tickets", description="Odd types", input_type=UnusualInput
)


@pytest.mark.parametrize(
    "arguments",
    [{"score": float("nan")}, {"score": float("inf")}, {"count": 2**63}, {"token": "x"}],
)
def test_arguments_that_would_change_when_stored_are_rejected(
    arguments: dict[str, object],
) -> None:
    with pytest.raises(InputError):
        UNUSUAL.check(arguments)


def test_stored_arguments_can_be_checked_again() -> None:
    stored = UNUSUAL.check({"ticketId": "42"})

    assert UNUSUAL.check(stored) == stored


def test_small_change_facts_must_be_true_or_false() -> None:
    with pytest.raises(ValidationError, match="easy_to_undo"):
        ActionSpec.model_validate(
            {
                "name": "x",
                "source": "tickets",
                "description": "x",
                "input_type": TicketInput,
                "only_edits_a_record": True,
                "easy_to_undo": "yes",
            }
        )


def _propose(*, source: str = "tickets", **changes: object) -> ActionCase:
    spec = CREATE_TICKET.model_copy(update={"source": source})
    return spec.propose(**{**PROPOSAL, **changes}, at=NOW, clock=lambda: NOW)


def _subject(size: int) -> dict[str, str]:
    """Arguments of which the JSON has this many bytes."""
    return {"subject": "x" * (size - len('{"subject": "", "tags": []}'))}


def _evidence(labels: int) -> tuple[RecordEvidence, ...]:
    return tuple(found(f"label-{number}") for number in range(labels))


PROPOSAL_LIMITS: list[tuple[str, int, Callable[[int], dict[str, object]]]] = [
    ("case_id", MAX_CASE_ID_BYTES, lambda size: {"case_id": "x" * size}),
    # Two bytes for each of these letters.
    ("case_id", MAX_CASE_ID_BYTES, lambda size: {"case_id": "é" * (size // 2) + "x" * (size % 2)}),
    ("source", MAX_SOURCE_BYTES, lambda size: {"source": "é" * (size // 2) + "x" * (size % 2)}),
    (
        "instance",
        MAX_INSTANCE_BYTES,
        lambda size: {"instance": "é" * (size // 2) + "x" * (size % 2)},
    ),
    ("reason", MAX_REASON_LENGTH, lambda size: {"reason": "é" * size}),
    ("citations", MAX_CITATIONS, lambda size: {"evidence": (EVIDENCE,) * size}),
    ("access_labels", MAX_ACCESS_LABELS, lambda size: {"evidence": _evidence(size)}),
    ("arguments", MAX_ARGUMENTS_BYTES, lambda size: {"arguments": _subject(size)}),
]


@pytest.mark.parametrize(("field", "limit", "sized"), PROPOSAL_LIMITS)
def test_a_proposal_may_reach_each_limit_but_not_pass_it(
    field: str, limit: int, sized: Callable[[int], dict[str, object]]
) -> None:
    case = _propose(**sized(limit))

    assert ActionCase.model_validate_json(case.model_dump_json()) == case
    with pytest.raises(InputError) as caught:
        _propose(**sized(limit + 1))
    assert list(caught.value.problems) == [field]
    assert f"has more than {limit} " in caught.value.problems[field]


def _approve(**changes: str) -> ActionCase:
    return ticket_case().approve(**{"person": "user-7", **changes}, at=NOW)


def _reject(**changes: str) -> ActionCase:
    return ticket_case().reject(**{"person": "user-7", **changes}, at=NOW)


def _correct(**changes: object) -> ActionCase:
    values = {"person": "user-7", "arguments": {"subject": "New"}, **changes}
    return ticket_case().correct(CREATE_TICKET, **values, at=NOW)


@pytest.mark.parametrize(
    ("field", "limit", "decide"),
    [
        *(
            (field, limit, lambda size, decide=decide, field=field: decide(**{field: "x" * size}))
            for decide in (_approve, _reject, _correct)
            for field, limit in (("person", MAX_PERSON_BYTES), ("comment", MAX_COMMENT_LENGTH))
        ),
        ("arguments", MAX_ARGUMENTS_BYTES, lambda size: _correct(arguments=_subject(size))),
    ],
)
def test_a_decision_may_reach_each_limit_but_not_pass_it(
    field: str, limit: int, decide: Callable[[int], ActionCase]
) -> None:
    assert len(decide(limit).log) == 2
    with pytest.raises(InputError, match=f"^'{field}': has more than {limit} "):
        decide(limit + 1)


def test_the_bytes_of_a_person_are_counted() -> None:
    with pytest.raises(InputError, match="person"):
        _approve(person="é" * (MAX_PERSON_BYTES // 2 + 1))


def test_arguments_are_counted_as_the_json_that_is_stored() -> None:
    # JSON writes this letter with six bytes.
    with pytest.raises(InputError, match="arguments"):
        _propose(arguments={"subject": "é" * (MAX_ARGUMENTS_BYTES // 6 + 1)})


HIDDEN = "secret text "


@pytest.mark.parametrize(
    "take_step",
    [
        lambda: _propose(case_id=HIDDEN * 1000, instance=HIDDEN * 1000, reason=HIDDEN * 1000),
        lambda: _propose(source=HIDDEN * 1000),
        lambda: _propose(arguments={"subject": HIDDEN * 100_000}),
        lambda: _approve(person=HIDDEN * 1000, comment=HIDDEN * 1000),
        lambda: _correct(arguments={"subject": HIDDEN * 100_000}),
    ],
)
def test_an_error_about_a_size_never_repeats_the_text(take_step: Callable[[], object]) -> None:
    with pytest.raises(InputError) as caught:
        take_step()

    assert HIDDEN.strip() not in text_of_error_and_attached(caught.value)


def test_every_part_that_is_too_large_is_named_at_once() -> None:
    with pytest.raises(InputError) as caught:
        _propose(case_id="x" * 9000, reason="x" * 9000)

    assert list(caught.value.problems) == ["case_id", "reason"]


def _receipt_with(previous: dict[str, object]) -> ActionReceipt:
    return RECEIPT.model_copy(update={"previous": previous})


def _previous(size: int, letter: str = "x") -> dict[str, object]:
    """Old values of which the JSON has this many bytes."""
    return {"text": letter * (size - len('{"text": ""}'))}


LARGE = _receipt_with(_previous(MAX_PREVIOUS_BYTES + 1))
LONG_COMMENT = "Timed out. " * 1000


def test_old_values_up_to_the_limit_are_kept() -> None:
    receipt = _receipt_with(_previous(MAX_PREVIOUS_BYTES))

    assert category_case().done(receipt, key=KEY, at=NOW).log[-1].receipt == receipt


def test_old_values_that_are_too_large_are_left_out_and_the_receipt_says_so() -> None:
    ran = category_case().done(LARGE, key=KEY, at=NOW)

    saved = ran.log[-1].receipt
    assert ran.status is ActionStatus.WAITING_FOR_REVIEW
    assert saved is not None
    assert (saved.ref, saved.already_done, saved.previous) == (TICKET, False, None)
    assert saved.previous_left_out is not None
    assert saved.previous_left_out.size_bytes == MAX_PREVIOUS_BYTES + 1
    assert "previous_left_out" in saved.model_dump(mode="json")
    assert ActionCase.model_validate_json(ran.model_dump_json()) == ran


def test_a_receipt_with_nothing_left_out_says_nothing() -> None:
    saved = category_case().done(RECEIPT, key=KEY, at=NOW).log[-1].receipt

    assert saved is not None
    assert saved.previous_left_out is None


def test_old_values_with_any_character_can_be_measured() -> None:
    large = _receipt_with({"text": "\x00" * MAX_PREVIOUS_BYTES})

    receipt = category_case().done(large, key=KEY, at=NOW).log[-1].receipt

    assert receipt is not None
    assert receipt.previous_left_out is not None


def test_a_number_too_long_for_json_is_left_out_and_the_rest_is_kept() -> None:
    receipt = _receipt_with({"rows": [{"number": 10**4300, "text": "old"}], "seen": True})
    corrected = _corrected(category_case().done(receipt, key=KEY, at=NOW))

    saved = corrected.log[1].receipt
    assert saved is not None
    assert saved.previous == {"rows": ({"text": "old"},), "seen": True}
    assert saved.previous_left_out is None
    assert saved.values_left_out is not None
    assert saved.values_left_out.places == ("previous.rows[0].number",)
    with pytest.raises(ActionStateError, match="already in the log"):
        corrected.done(receipt, key=KEY, at=NOW)


def test_a_receipt_can_lose_a_value_and_then_be_too_large() -> None:
    receipt = _receipt_with({"gone": b"x", "text": "x" * MAX_PREVIOUS_BYTES})

    saved = category_case().done(receipt, key=KEY, at=NOW).log[-1].receipt

    assert saved is not None
    assert saved.previous is None
    assert saved.previous_left_out is not None
    assert saved.values_left_out is not None


@pytest.mark.parametrize("report", ["failed", "done"])
@pytest.mark.parametrize(
    ("comment", "expected"),
    [
        ("Time\x00d out\ud800", r"Timed out \[characters left out, sha256 [0-9a-f]{16}\]"),
        ("\ud800", r"\[characters left out, sha256 [0-9a-f]{16}\]"),
        (
            "Timed out\x00" * 1000,
            r"(Timed out)+[Timed ou]* \[characters left out, shortened, sha256 [0-9a-f]{16}\]",
        ),
        (b"Timed out", r"\[left out\]"),
        (None, r"\[left out\]"),
    ],
)
def test_a_comment_of_a_result_that_cannot_be_stored_says_what_was_left_out(
    report: str, comment: str, expected: str
) -> None:
    def add(case: ActionCase) -> ActionCase:
        if report == "failed":
            return case.failed(key=KEY, at=NOW, comment=comment)
        return case.done(RECEIPT, key=KEY, at=NOW, comment=comment)

    ran = add(category_case())

    saved = ran.log[-1].comment
    assert re.fullmatch(expected, saved)
    assert len(saved) <= MAX_COMMENT_LENGTH
    with pytest.raises(ActionStateError, match="already in the log"):
        add(
            _corrected(
                ran if report == "done" else ran.done(RECEIPT, key=KEY, at=NOW + MICROSECOND)
            )
        )


@pytest.mark.parametrize("comment", ["\x00", "\ud800"])
def test_a_decision_with_a_comment_that_cannot_be_stored_is_refused(comment: str) -> None:
    with pytest.raises(ValidationError, match="comment"):
        _approve(comment=comment)


def test_the_longest_number_that_json_can_hold_is_kept() -> None:
    receipt = _receipt_with({"number": 10**4300 - 1})

    assert category_case().done(receipt, key=KEY, at=NOW).log[-1].receipt == receipt


@pytest.mark.parametrize("report", ["failed", "done"])
def test_the_long_comment_of_a_result_is_shortened_and_says_so(report: str) -> None:
    case = category_case()
    ran = (
        case.failed(key=KEY, at=NOW, comment=LONG_COMMENT)
        if report == "failed"
        else case.done(RECEIPT, key=KEY, at=NOW, comment=LONG_COMMENT)
    )

    comment = ran.log[-1].comment
    assert len(comment) == MAX_COMMENT_LENGTH
    assert comment.startswith("Timed out. Timed out.")
    assert "[shortened, sha256 " in comment


def test_the_comment_of_a_failure_up_to_the_limit_is_kept() -> None:
    comment = "x" * MAX_COMMENT_LENGTH

    assert category_case().failed(key=KEY, at=NOW, comment=comment).log[-1].comment == comment


@pytest.mark.parametrize("early", [timedelta(0), timedelta(seconds=1)])
def test_a_result_made_smaller_is_recognised_when_delivered_again(early: timedelta) -> None:
    sent = NOW - early
    ran = category_case().failed(key=KEY, at=sent, comment=LONG_COMMENT)
    corrected = _corrected(ran.done(LARGE, key=KEY, at=sent + MICROSECOND))
    saved = corrected.log[2].receipt
    assert saved is not None

    for again in (LARGE, saved):
        with pytest.raises(ActionStateError, match="already in the log"):
            corrected.done(again, key=KEY, at=sent + MICROSECOND)
    for comment in (LONG_COMMENT, corrected.log[1].comment):
        with pytest.raises(ActionStateError, match="already in the log"):
            corrected.failed(key=KEY, at=sent, comment=comment)


def test_different_results_stay_different_when_made_smaller() -> None:
    failed = category_case().failed(key=KEY, at=NOW, comment=LONG_COMMENT)
    with pytest.raises(UnexpectedResultError):
        failed.failed(key=KEY, at=NOW, comment=LONG_COMMENT + "Refused")
    corrected = _corrected(failed.done(LARGE, key=KEY, at=NOW + MICROSECOND))

    other = _receipt_with(_previous(MAX_PREVIOUS_BYTES + 1, "y"))

    with pytest.raises(UnexpectedResultError):
        corrected.done(other, key=KEY, at=NOW + MICROSECOND)


def _case_from_before_the_limits() -> ActionCase:
    """A case in which every part is over its limit, as an older version stored it."""
    stored = _corrected(
        category_case()
        .failed(key=KEY, at=NOW, comment="x")
        .done(RECEIPT, key=KEY, at=NOW + MICROSECOND)
    ).model_dump(mode="json")
    proposed, failed, done, corrected = stored["log"]
    large = {"category": "x" * (MAX_ARGUMENTS_BYTES + 1)}
    changes = {
        "case_id": "x" * (MAX_CASE_ID_BYTES + 1),
        "source": "x" * (MAX_SOURCE_BYTES + 1),
        "instance": "x" * (MAX_INSTANCE_BYTES + 1),
        "reason": "x" * (MAX_REASON_LENGTH + 1),
        "citations": stored["citations"] * (MAX_CITATIONS + 1),
        "access_labels": [f"label-{number}" for number in range(MAX_ACCESS_LABELS + 1)],
        "log": [
            {**proposed, "arguments": large},
            {**failed, "comment": LONG_COMMENT},
            {**done, "receipt": LARGE.model_dump(mode="json", exclude={"previous_left_out"})},
            {**corrected, "person": "x" * (MAX_PERSON_BYTES + 1), "comment": LONG_COMMENT},
        ],
    }
    return ActionCase.model_validate_json(json.dumps({**stored, **changes}))


def test_a_stored_case_over_every_limit_loads_and_takes_a_new_step() -> None:
    case = _case_from_before_the_limits()
    receipt = case.log[2].receipt

    assert receipt is not None
    assert receipt.previous == LARGE.previous
    assert (
        case.done(RECEIPT, key=f"{case.case_id}:2", at=NOW + LIMIT).status is ActionStatus.FINISHED
    )


def test_a_full_result_from_before_the_limits_is_recognised() -> None:
    case = _case_from_before_the_limits()

    with pytest.raises(ActionStateError, match="already in the log"):
        case.done(LARGE, key=f"{case.case_id}:1", at=NOW + MICROSECOND)
    with pytest.raises(ActionStateError, match="already in the log"):
        case.failed(key=f"{case.case_id}:1", at=NOW, comment=LONG_COMMENT)


def _unexpected(report: Callable[[], ActionCase], problem: str) -> ActionCase:
    """The case to save after a result that does not fit."""
    with pytest.raises(UnexpectedResultError, match=problem) as caught:
        report()
    return caught.value.case


OTHER = _receipt_with({"category": "printer"})


@pytest.mark.parametrize("key", [KEY, "case-9:1", "", "\ud800", b"case-2:2", None])
def test_a_result_that_names_another_command_is_kept_for_a_person_to_check(key: str) -> None:
    corrected = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW))

    def report(case: ActionCase) -> ActionCase:
        return case.done(OTHER, key=key, at=NOW + LIMIT, comment="Done", clock=lambda: NOW + LIMIT)

    checked = _unexpected(lambda: report(corrected), "does not name the current command")

    assert corrected.status is ActionStatus.READY
    assert checked.status is ActionStatus.WAITING_FOR_REVIEW
    last = checked.log[-1]
    assert (last.event, last.receipt) == (ActionEvent.UNEXPECTED, OTHER)
    assert re.match(
        r'A person must check this result. It says "done" for the command "', last.comment
    )
    assert last.comment.endswith("Done")
    assert ActionCase.model_validate_json(checked.model_dump_json()) == checked
    with pytest.raises(ActionStateError, match="already in the log"):
        report(checked)


def test_a_failure_that_names_another_command_is_kept_too() -> None:
    corrected = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW))

    checked = _unexpected(
        lambda: corrected.failed(key=KEY, at=NOW + MICROSECOND, comment=LONG_COMMENT),
        "does not name the current command",
    )

    assert checked.status is ActionStatus.WAITING_FOR_REVIEW
    assert checked.log[-1].receipt is None
    assert len(checked.log[-1].comment) == MAX_COMMENT_LENGTH
    assert f'"failed" for the command "{KEY}"' in checked.log[-1].comment


@pytest.mark.parametrize("early", [timedelta(0), timedelta(seconds=1)])
def test_a_new_try_with_the_time_of_an_earlier_one_is_kept_for_a_person(early: timedelta) -> None:
    failed = category_case().failed(key=KEY, at=NOW - early, comment="Timed out")

    checked = _unexpected(
        lambda: failed.done(RECEIPT, key=KEY, at=NOW - early), "the time of an earlier try"
    )

    assert checked.status is ActionStatus.WAITING_FOR_REVIEW
    assert checked.log[-1].receipt == RECEIPT


def test_an_action_that_ran_although_it_was_rejected_meanwhile_is_kept() -> None:
    started = ticket_case().approve(person="user-7", at=NOW).start(at=NOW)
    rejected = started.reject(person="user-7", at=NOW)

    checked = _unexpected(
        lambda: rejected.done(RECEIPT, key=TICKET_KEY, at=NOW), "the case is rejected"
    )

    assert checked.status is ActionStatus.WAITING_FOR_REVIEW
    assert checked.log[-1].receipt == RECEIPT
    assert checked.approve(person="user-7", at=NOW).status is ActionStatus.FINISHED
    with pytest.raises(ActionStateError) as caught:
        rejected.failed(key=TICKET_KEY, at=NOW, comment="Timed out")
    assert not isinstance(caught.value, UnexpectedResultError)


def test_the_result_of_a_running_try_is_kept_after_an_unexpected_one() -> None:
    running = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW)).start(at=NOW + LIMIT)
    checked = _unexpected(lambda: running.done(OTHER, key=KEY, at=NOW + LIMIT), "current command")

    both = _unexpected(
        lambda: checked.done(RECEIPT, key=SECOND_KEY, at=NOW + LIMIT),
        "the case is waiting_for_review",
    )

    assert [entry.receipt for entry in both.log[-2:]] == [OTHER, RECEIPT]


def test_a_second_result_of_an_action_that_is_logged_as_done_changes_nothing() -> None:
    ran = category_case().done(RECEIPT, key=KEY, at=NOW)

    with pytest.raises(ActionStateError, match="cannot be done") as caught:
        ran.done(RECEIPT, key=KEY, at=NOW + MICROSECOND)

    assert not isinstance(caught.value, UnexpectedResultError)


def test_a_case_that_waits_for_approval_still_does_after_an_unexpected_result() -> None:
    checked = _unexpected(
        lambda: ticket_case().done(RECEIPT, key="case-9:1", at=NOW), "current command"
    )

    assert checked.status is ActionStatus.WAITING_FOR_APPROVAL
    assert checked.approve(person="user-7", at=NOW).status is ActionStatus.READY


def test_after_an_unexpected_result_a_person_can_let_the_same_arguments_run() -> None:
    corrected = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW))
    checked = _unexpected(
        lambda: corrected.done(OTHER, key=KEY, at=NOW + MICROSECOND), "current command"
    )

    again = _corrected(checked).start(at=NOW + LIMIT)

    assert again.command().key == "case-2:3"
    assert again.command().arguments == {"category": "hardware"}


def test_the_text_of_an_error_about_an_unexpected_result_has_no_stored_text() -> None:
    with pytest.raises(UnexpectedResultError) as caught:
        category_case().done(_receipt_with({"a": HIDDEN}), key=HIDDEN, at=NOW, comment=HIDDEN)

    assert HIDDEN.strip() not in str(caught.value) + repr(caught.value)
    assert caught.value.__cause__ is caught.value.__context__ is None


def test_a_command_needs_a_try_that_has_started() -> None:
    case = category_case()

    with pytest.raises(ActionStateError, match="must be started"):
        case.command()
    started = case.start(at=NOW)
    assert started.status is ActionStatus.READY
    assert started.command().arguments == {"category": "network"}
    with pytest.raises(ActionStateError, match="must be started"):
        started.failed(key=KEY, at=NOW, comment="Timed out").command()


def test_two_tries_that_start_at_the_same_time_are_different_steps() -> None:
    case = category_case()

    assert case.start(at=NOW) != case.start(at=NOW)


@pytest.mark.parametrize(
    "case",
    [ticket_case(), ticket_case().reject(person="user-7", at=NOW)],
    ids=["waiting", "rejected"],
)
def test_only_an_action_that_is_ready_can_start(case: ActionCase) -> None:
    with pytest.raises(ActionStateError, match="cannot run"):
        case.start(at=NOW)


def _tried(case: ActionCase, steps: int) -> ActionCase:
    """The case with failed tries up to this number of steps."""
    key = f"{case.case_id}:1"
    while len(case.log) < steps:
        case = case.start(at=NOW).failed(
            key=key, at=NOW - MICROSECOND * len(case.log), comment="Timed out"
        )
    return case


def test_the_last_try_leaves_room_for_every_step_that_can_follow() -> None:
    approved = ticket_case().approve(person="user-7", at=NOW)
    started = _tried(approved, MAX_STEPS - 4).start(at=NOW)

    checked = _unexpected(
        lambda: started.reject(person="user-7", at=NOW).done(RECEIPT, key=TICKET_KEY, at=NOW),
        "rejected",
    )

    assert len(checked.approve(person="user-7", at=NOW).log) == MAX_STEPS


def test_a_try_without_room_for_its_result_is_refused_before_it_runs() -> None:
    full = _tried(category_case(), MAX_STEPS - 3)

    with pytest.raises(ActionLimitError, match="at most 100 steps and 4000000 bytes"):
        full.start(at=NOW)
    with pytest.raises(ActionStateError, match="must be started"):
        full.command()
    assert full.reject(person="user-7", at=NOW).status is ActionStatus.REJECTED


def test_a_correction_that_could_never_run_is_refused() -> None:
    def ran(steps: int) -> ActionCase:
        tried = _tried(category_case(), steps - 2)
        return tried.start(at=NOW).done(RECEIPT, key=KEY, at=NOW)

    assert _corrected(ran(MAX_STEPS - 5)).start(at=NOW + LIMIT).command().key == SECOND_KEY
    with pytest.raises(ActionLimitError):
        _corrected(ran(MAX_STEPS - 3))
    assert ran(MAX_STEPS - 3).approve(person="user-7", at=NOW).status is ActionStatus.FINISHED


# Each part as large as it can be. An emoji takes 12 bytes in JSON and 4 in a text column.
LARGEST = ActionReceipt.model_validate(
    {
        "ref": dict.fromkeys(("source", "instance", "source_id"), "😀" * 9000),
        "already_done": False,
        "previous": _previous(MAX_PREVIOUS_BYTES),
        "values_left_out": {"count": 10**9, "places": ["😀" * 100] * 10},
    }
)


def _largest_result(case: ActionCase, version: int) -> ActionCase:
    return case.done(
        LARGEST, key=f"{case.case_id}:{version}", at=NOW + LIMIT, comment="😀" * MAX_COMMENT_LENGTH
    )


def test_the_room_for_a_result_and_a_decision_is_large_enough_for_any() -> None:
    ran = _largest_result(category_case(), 1)
    closed = ran.approve(
        person="é" * (MAX_PERSON_BYTES // 2), at=NOW + LIMIT, comment="😀" * MAX_COMMENT_LENGTH
    )

    receipt = ran.log[-1].receipt
    assert receipt is not None
    assert receipt.previous is not None
    for entry, room in (
        (ran.log[-1], actions._MAX_RESULT_BYTES),
        (closed.log[-1], actions._MAX_CLOSING_BYTES),
    ):
        assert room * 0.95 < actions._stored_bytes_of_step(entry) <= room


def test_the_largest_proposal_has_room_for_a_try() -> None:
    evidence = RecordEvidence(
        record=EVIDENCE.record.model_copy(
            update={
                "ref": SourceRef(source="😀" * 63, instance="😀" * 63, source_id="😀" * 512),
            }
        )
    )
    case = _propose(
        case_id="x" * MAX_CASE_ID_BYTES,
        reason="😀" * MAX_REASON_LENGTH,
        arguments=_subject(MAX_ARGUMENTS_BYTES),
        evidence=(evidence,) * MAX_CITATIONS,
    )

    assert case.approve(person="user-7", at=NOW).start(at=NOW).command()


def _with_a_large_result_to_check(case: ActionCase) -> ActionCase:
    return _unexpected(
        lambda: case.start(at=NOW + LIMIT).done(
            LARGEST,
            key=f"case-9:{len(case.log)}",
            at=NOW + LIMIT,
            comment="😀" * MAX_COMMENT_LENGTH,
        ),
        "current command",
    )


def _corrected_with_large_parts(case: ActionCase) -> ActionCase:
    return case.correct(
        SET_CATEGORY,
        person="x" * MAX_PERSON_BYTES,
        at=NOW + LIMIT,
        arguments={"category": "x" * (MAX_ARGUMENTS_BYTES - 50)},
        comment="😀" * MAX_COMMENT_LENGTH,
    )


def test_a_case_of_large_results_stays_within_the_size_and_can_be_closed() -> None:
    case, results = _with_a_large_result_to_check(category_case()), 1
    while results < MAX_STEPS and _has_room(_corrected_with_large_parts, case):
        # Whatever can be approved or corrected can also run.
        case = _with_a_large_result_to_check(_corrected_with_large_parts(case))
        results += 1

    closed = case.approve(person="user-7", at=NOW + LIMIT, comment="😀" * MAX_COMMENT_LENGTH)
    assert results > 4
    assert closed.status is ActionStatus.FINISHED
    assert actions._stored_bytes(closed) <= MAX_CASE_BYTES


def _started(case: ActionCase) -> ActionCase:
    return case.start(at=NOW)


def _has_room(take_step: Callable[[ActionCase], ActionCase], case: ActionCase) -> bool:
    try:
        take_step(case)
    except ActionLimitError:
        return False
    return True


def test_the_size_limit_is_checked_to_the_byte(monkeypatch: pytest.MonkeyPatch) -> None:
    case = category_case()
    needed = (
        actions._stored_bytes(case)
        + 4 * actions._row_bytes(case)
        + actions._MAX_RESULT_BYTES
        + 2 * actions._MAX_CLOSING_BYTES
    )

    monkeypatch.setattr(actions, "MAX_CASE_BYTES", needed)
    assert case.start(at=NOW).command()
    monkeypatch.setattr(actions, "MAX_CASE_BYTES", needed - 1)
    with pytest.raises(ActionLimitError):
        case.start(at=NOW)


def test_tries_without_a_result_keep_their_room() -> None:
    case = category_case()
    tries = 0
    while tries < MAX_STEPS and _has_room(_started, case):
        case = case.start(at=NOW)
        tries += 1

    # Every result comes in after all, each as large as it can be.
    case = case.reject(person="user-7", at=NOW)
    for number in range(tries):
        receipt = LARGEST.model_copy(update={"already_done": number > 0})
        case = _unexpected(
            lambda case=case, number=number, receipt=receipt: case.done(
                receipt,
                key="case-9:1",
                at=NOW + MICROSECOND * number,
                comment="😀" * MAX_COMMENT_LENGTH,
            ),
            "current command",
        ).approve(person="user-7", at=NOW + LIMIT, comment="😀" * MAX_COMMENT_LENGTH)
    assert 1 < tries < MAX_STEPS
    assert actions._stored_bytes(case) <= MAX_CASE_BYTES


def _with_steps(case: ActionCase, count: int) -> ActionCase:
    """The case with failures that an older version logged without a limit."""
    failure = {"event": "failed", "at": NOW, "comment": "Timed out"}
    stored = case.model_dump()
    return ActionCase.model_validate(stored | {"log": (*stored["log"], *[failure] * count)})


def test_a_case_from_before_the_limit_of_steps_takes_a_result_but_no_new_try() -> None:
    case = _with_steps(category_case(), 200)

    with pytest.raises(ActionLimitError):
        case.start(at=NOW)
    ran = case.done(RECEIPT, key=KEY, at=NOW + MICROSECOND)
    assert ran.status is ActionStatus.WAITING_FOR_REVIEW
    assert ran.approve(person="user-7", at=NOW + LIMIT).status is ActionStatus.FINISHED
    assert case.failed(key=KEY, at=NOW + MICROSECOND, comment="No").status is ActionStatus.READY
    assert case.reject(person="user-7", at=NOW).status is ActionStatus.REJECTED


def test_a_proposal_from_before_the_size_limit_can_be_rejected_but_not_approved() -> None:
    stored = ticket_case().model_dump()
    (proposed,) = stored["log"]
    large = proposed | {"arguments": {"subject": "x" * MAX_CASE_BYTES}}
    case = ActionCase.model_validate(stored | {"log": (large,)})

    with pytest.raises(ActionLimitError):
        case.approve(person="user-7", at=NOW)
    assert case.reject(person="user-7", at=NOW).status is ActionStatus.REJECTED


def test_a_failure_of_a_running_try_is_kept_after_an_unexpected_result() -> None:
    running = _corrected(category_case().done(RECEIPT, key=KEY, at=NOW)).start(at=NOW + LIMIT)
    checked = _unexpected(lambda: running.done(OTHER, key=KEY, at=NOW + LIMIT), "current command")

    both = _unexpected(
        lambda: checked.failed(key=SECOND_KEY, at=NOW + LIMIT, comment="Refused"),
        "the case is waiting_for_review",
    )

    assert both.log[-1].comment.endswith("Refused")


def test_an_unexpected_result_sent_again_with_another_comment_does_not_reopen_the_case() -> None:
    rejected = ticket_case().approve(person="user-7", at=NOW).reject(person="user-7", at=NOW)
    checked = _unexpected(
        lambda: rejected.done(RECEIPT, key=TICKET_KEY, at=NOW, comment="First"), "rejected"
    )
    closed = checked.approve(person="user-7", at=NOW)

    with pytest.raises(ActionStateError, match="already in the log"):
        closed.done(RECEIPT, key=TICKET_KEY, at=NOW, comment="Second")


def test_an_action_that_ran_without_approval_is_kept_for_a_person_to_check() -> None:
    checked = _unexpected(
        lambda: ticket_case().done(RECEIPT, key=TICKET_KEY, at=NOW), "waiting_for_approval"
    )

    assert checked.status is ActionStatus.WAITING_FOR_APPROVAL
    assert checked.log[-1].receipt == RECEIPT
