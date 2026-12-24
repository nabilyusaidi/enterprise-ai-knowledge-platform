import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import BaseModel, Field, SecretStr, ValidationError

from knowledge_platform.core import (
    ActionCase,
    ActionEvent,
    ActionReceipt,
    ActionSpec,
    ActionStateError,
    ActionStatus,
    ApprovalMode,
    InputError,
    PassageEvidence,
    SourceRef,
)

NOW = datetime(2026, 12, 24, 3, 0, tzinfo=UTC)
EVIDENCE = PassageEvidence(
    ref=SourceRef(source="runbooks", instance="repo", source_id="ssh.md"),
    kind="runbook",
    title="SSH brute force",
    access_label="soc",
    passage=2,
    text="Open a ticket when a login succeeded.",
    score=0.8,
)
TICKET = SourceRef(source="tickets", instance="lab", source_id="42")
RECEIPT = ActionReceipt(ref=TICKET, already_done=False, previous={"category": "software"})


class TicketInput(BaseModel):
    subject: str
    tags: list[str] = []


class CategoryInput(BaseModel):
    category: str


CREATE_TICKET = ActionSpec(
    name="create_ticket", description="Opens a ticket", input_type=TicketInput
)
SET_CATEGORY = ActionSpec(
    name="set_category",
    description="Sets a ticket's category",
    input_type=CategoryInput,
    approval=ApprovalMode.REVIEW_AFTER,
    only_edits_a_record=True,
    easy_to_undo=True,
)


def ticket_case() -> ActionCase:
    return CREATE_TICKET.propose(
        case_id="case-1",
        source="tickets",
        instance="lab",
        arguments={"subject": "SSH attack"},
        reason="Login succeeded after failures",
        evidence=(EVIDENCE,),
        at=NOW,
    )


def category_case() -> ActionCase:
    return SET_CATEGORY.propose(
        case_id="case-2",
        source="tickets",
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
        case.done(RECEIPT, at=NOW)


def test_approved_action_runs_and_finishes() -> None:
    approved = ticket_case().approve(person="user-7", at=NOW)

    assert approved.status is ActionStatus.READY
    assert approved.command().arguments["subject"] == "SSH attack"
    assert approved.done(RECEIPT, at=NOW).status is ActionStatus.FINISHED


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
    assert corrected.command().arguments["subject"] == "SSH attack on web-1"


def test_review_after_runs_first_and_then_waits_for_a_person() -> None:
    case = category_case()

    assert case.status is ActionStatus.READY
    ran = case.done(RECEIPT, at=NOW)
    assert ran.status is ActionStatus.WAITING_FOR_REVIEW
    assert ran.approve(person="user-7", at=NOW).status is ActionStatus.FINISHED


def test_review_after_correction_runs_again_as_a_new_command() -> None:
    ran = category_case().done(RECEIPT, at=NOW)

    corrected = ran.correct(
        SET_CATEGORY, person="user-7", at=NOW, arguments={"category": "hardware"}
    )

    assert corrected.status is ActionStatus.READY
    assert corrected.command().arguments == {"category": "hardware"}
    assert corrected.command().key != category_case().command().key
    assert corrected.done(RECEIPT, at=NOW).status is ActionStatus.FINISHED


def test_an_action_that_already_ran_is_corrected_not_rejected() -> None:
    with pytest.raises(ActionStateError):
        category_case().done(RECEIPT, at=NOW).reject(person="user-7", at=NOW)


def test_failed_action_keeps_its_key_for_the_retry() -> None:
    approved = ticket_case().approve(person="user-7", at=NOW)

    failed = approved.failed(at=NOW, comment="Timed out")

    assert failed.status is ActionStatus.READY
    assert failed.command() == approved.command()


def test_log_keeps_every_step_with_who_when_and_what_changed() -> None:
    later = NOW + timedelta(minutes=5)

    case = (
        ticket_case()
        .correct(CREATE_TICKET, person="user-7", at=later, arguments={"subject": "New"})
        .done(RECEIPT, at=later)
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
            source="tickets",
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
            source="tickets",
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
        source="tickets",
        instance="lab",
        arguments={"subject": "x", "tags": ["a"]},
        reason="r",
        evidence=(EVIDENCE,),
        at=NOW,
    ).approve(person="user-7", at=NOW)

    with pytest.raises(AttributeError):
        case.command().arguments["tags"].append("b")  # type: ignore[union-attr]

    assert case.command().arguments["tags"] == ("a",)


def test_case_shows_the_target_the_evidence_and_who_may_see_it() -> None:
    case = ticket_case()

    assert (case.source, case.instance) == ("tickets", "lab")
    assert case.citations == (EVIDENCE.citation,)
    assert case.access_labels == {"soc"}
    command = case.approve(person="user-7", at=NOW).command()
    assert (command.source, command.instance) == ("tickets", "lab")


def test_an_action_that_keeps_failing_can_be_stopped() -> None:
    failing = ticket_case().approve(person="user-7", at=NOW).failed(at=NOW, comment="Refused")

    assert failing.reject(person="user-7", at=NOW).status is ActionStatus.REJECTED


def test_time_cannot_go_backwards() -> None:
    with pytest.raises(ActionStateError, match="earlier"):
        ticket_case().approve(person="user-7", at=NOW - timedelta(seconds=1))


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


UNUSUAL = ActionSpec(name="unusual", description="Odd types", input_type=UnusualInput)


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
                "description": "x",
                "input_type": TicketInput,
                "only_edits_a_record": True,
                "easy_to_undo": "yes",
            }
        )
