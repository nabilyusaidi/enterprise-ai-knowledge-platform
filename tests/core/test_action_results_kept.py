"""No result of an action that ran is lost, whatever the order, the time or the values."""

import json
import random
import re
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import NamedTuple

import pytest
from pydantic import BaseModel

from knowledge_platform.core import (
    ActionCase,
    ActionEvent,
    ActionLimitError,
    ActionReceipt,
    ActionSpec,
    ActionStateError,
    ActionStatus,
    ApprovalMode,
    Record,
    RecordEvidence,
    SourceRef,
    UnexpectedResultError,
    action_limits,
)
from knowledge_platform.core.action_limits import MAX_CASE_BYTES, MAX_STEPS, stored_bytes
from knowledge_platform.core.connector import storable_text
from knowledge_platform.core.json_data import MAX_DEPTH

NOW = datetime(2026, 12, 24, 3, 0, tzinfo=UTC)
KEY = "case-1:1"
SECOND_KEY = "case-1:2"


def minute(number: float) -> datetime:
    return NOW + timedelta(minutes=number)


class CategoryInput(BaseModel):
    category: str


SET_CATEGORY = ActionSpec(
    name="set_category",
    source="tickets",
    description="Sets a ticket's category",
    input_type=CategoryInput,
    approval=ApprovalMode.REVIEW_AFTER,
    only_edits_a_record=True,
    easy_to_undo=True,
)
OPEN_TICKET = ActionSpec(
    name="open_ticket", source="tickets", description="Opens a ticket", input_type=CategoryInput
)


def new_case(spec: ActionSpec = SET_CATEGORY) -> ActionCase:
    return spec.propose(
        case_id="case-1",
        instance="lab",
        arguments={"category": "network"},
        reason="Mentions VPN",
        evidence=(
            RecordEvidence(
                record=Record(
                    ref=SourceRef(source="wazuh", instance="lab", source_id="1"),
                    kind="alert",
                    title="SSH brute force",
                    access_label="soc",
                    occurred_at=NOW,
                )
            ),
        ),
        at=NOW,
    )


def receipt(source_id: object = "1", previous: object = None) -> ActionReceipt:
    return ActionReceipt.model_validate(
        {
            "ref": {"source": "tickets", "instance": "lab", "source_id": source_id},
            "already_done": False,
            "previous": previous,
        }
    )


def correct(case: ActionCase, at: datetime, category: str = "hardware") -> ActionCase:
    return case.correct(SET_CATEGORY, person="maria", at=at, arguments={"category": category})


def unexpected(report: Callable[[], ActionCase]) -> ActionCase:
    """The case to save after a result that does not fit."""
    with pytest.raises(UnexpectedResultError) as caught:
        report()
    saved = caught.value.case
    assert saved.log[-1].event is ActionEvent.UNEXPECTED
    assert ActionCase.model_validate_json(saved.model_dump_json()) == saved
    return saved


# A late result


def _rejected_since() -> tuple[ActionCase, str]:
    return new_case().start(at=minute(2)).reject(person="maria", at=minute(13)), KEY


def _started_again_since() -> tuple[ActionCase, str]:
    return new_case().start(at=minute(2)).start(at=minute(12)), KEY


def _another_result_since() -> tuple[ActionCase, str]:
    started = new_case().start(at=minute(2))
    return unexpected(lambda: started.done(receipt("9"), key="case-9:1", at=minute(12))), KEY


@pytest.mark.parametrize("before", [_rejected_since, _started_again_since, _another_result_since])
def test_a_late_result_is_kept_with_both_times(
    before: Callable[[], tuple[ActionCase, str]],
) -> None:
    case, key = before()

    saved = unexpected(lambda: case.done(receipt("7"), key=key, at=minute(3)))

    last = saved.log[-1]
    assert (last.at, last.reported_at) == (case.log[-1].at, minute(3))
    assert last.receipt == receipt("7")
    assert saved.status is ActionStatus.WAITING_FOR_REVIEW
    with pytest.raises(ActionStateError, match="already in the log"):
        saved.done(receipt("7"), key=key, at=minute(3))


@pytest.mark.parametrize(
    "at",
    [
        minute(60 * 24 * 365),
        datetime(1, 1, 1, tzinfo=UTC),
        datetime(9999, 12, 31, 23, 59, tzinfo=UTC),
        datetime(2026, 12, 24, 3, 0),  # noqa: DTZ001
        None,
    ],
    ids=["a year ahead", "the first year", "the last year", "without a time zone", "none"],
)
def test_a_result_is_never_refused_for_its_time(at: datetime) -> None:
    started = new_case().start(at=NOW)

    def report(case: ActionCase) -> ActionCase:
        return case.done(receipt("7"), key=KEY, at=at, clock=lambda: minute(1))

    saved = unexpected(lambda: report(started))

    assert saved.log[-1].receipt == receipt("7")
    # The next step is not blocked by a time far ahead.
    assert saved.log[-1].at <= minute(1)
    assert saved.approve(person="maria", at=minute(1)).status is ActionStatus.FINISHED
    with pytest.raises(ActionStateError, match="already in the log"):
        report(saved)


# A second result


def test_a_second_item_is_kept_for_a_person_to_check() -> None:
    started = new_case(OPEN_TICKET).approve(person="maria", at=NOW).start(at=NOW).start(at=NOW)
    ran = started.done(receipt("1"), key=KEY, at=minute(1))

    both = unexpected(lambda: ran.done(receipt("2"), key=KEY, at=minute(2)))

    assert both.status is ActionStatus.WAITING_FOR_REVIEW
    assert [entry.receipt for entry in both.log[-2:]] == [receipt("1"), receipt("2")]


@pytest.mark.parametrize("at", [minute(1), minute(2), minute(20)])
def test_the_same_item_of_the_same_command_is_already_in_the_log(at: datetime) -> None:
    ran = new_case().start(at=NOW).start(at=NOW).done(receipt("1"), key=KEY, at=minute(1))
    again = receipt("1", {"category": "network"}).model_copy(update={"already_done": True})

    with pytest.raises(ActionStateError, match="already in the log") as caught:
        ran.done(again, key=KEY, at=at)

    assert not isinstance(caught.value, UnexpectedResultError)


# Values


def _lists(levels: int, inside: object) -> object:
    for _ in range(levels):
        inside = [inside]
    return inside


def _dicts(levels: int, inside: object) -> object:
    for _ in range(levels):
        inside = {"a": inside}
    return inside


def _mixed(levels: int, inside: object) -> object:
    for number in range(levels):
        inside = {"a": inside} if number % 2 else [inside]
    return inside


@pytest.mark.parametrize("inside", [1, [], {}, None, b"x"], ids=repr)
@pytest.mark.parametrize("nest", [_lists, _dicts, _mixed])
@pytest.mark.parametrize("levels", [*range(MAX_DEPTH - 3, MAX_DEPTH + 3), 40, 400])
def test_old_values_of_any_depth_are_kept_and_the_case_goes_on(
    levels: int, nest: Callable[[int, object], object], inside: object
) -> None:
    saved = receipt("1", {"kept": 1, "deep": nest(levels, inside)})

    assert saved.previous is not None
    assert saved.previous["kept"] == 1
    assert ActionReceipt.model_validate_json(saved.model_dump_json()) == saved
    ran = new_case().start(at=NOW).done(saved, key=KEY, at=NOW)
    assert correct(ran, NOW).start(at=NOW).command().key == SECOND_KEY


def test_whole_numbers_count_with_all_their_digits() -> None:
    saved = receipt("1", {"a": [10**4299] * 999_990})

    assert saved.previous is None
    assert saved.values_left_out is not None


@pytest.mark.parametrize("source_id", ["\x00", "\ud800", " \x00 ", " ", "", b"42", None, {"a": 1}])
def test_a_result_without_a_readable_id_is_kept_without_a_reference(source_id: object) -> None:
    saved = receipt(source_id, {"category": "old"})

    assert saved.ref is None
    assert saved.previous == {"category": "old"}
    assert saved.values_left_out is not None
    assert saved.values_left_out.places == ("ref.source_id",)
    checked = unexpected(lambda: new_case().start(at=NOW).done(saved, key=KEY, at=NOW))
    assert checked.status is ActionStatus.WAITING_FOR_REVIEW
    assert checked.log[-1].receipt == saved
    with pytest.raises(ActionStateError, match="already in the log"):
        checked.done(saved, key=KEY, at=NOW)
    # Nothing says that this is the same item.
    unexpected(lambda: checked.done(saved, key=KEY, at=minute(1)))


@pytest.mark.parametrize("ref", [None, "42", 42, {}])
def test_a_result_with_something_else_for_a_reference_is_kept(ref: object) -> None:
    saved = ActionReceipt.model_validate({"ref": ref, "already_done": False})

    assert saved.ref is None


def test_an_id_that_is_a_number_is_kept_as_text() -> None:
    assert receipt(42) == receipt("42")


def test_the_names_of_what_was_left_out_do_not_show_in_a_printed_receipt() -> None:
    saved = receipt("1", {"secret-name": b"x"})

    assert saved.values_left_out is not None
    assert "secret-name" in saved.values_left_out.places[0]
    assert "secret-name" not in repr(saved)


# An unexpected failure


@pytest.mark.parametrize("key", [KEY, "case-9:1"])
def test_an_unexpected_failure_leaves_a_rejected_case_as_it_is(key: str) -> None:
    rejected = new_case().start(at=NOW).reject(person="maria", at=NOW)

    saved = unexpected(lambda: rejected.failed(key=key, at=NOW, comment="Refused"))

    assert saved.status is ActionStatus.REJECTED
    assert saved.log[-1].comment.endswith("Refused")
    with pytest.raises(ActionStateError, match="cannot be corrected"):
        correct(saved, NOW)


def test_an_unexpected_failure_leaves_a_ready_case_ready() -> None:
    started = new_case().start(at=NOW)

    saved = unexpected(lambda: started.failed(key="case-9:1", at=NOW, comment="Refused"))

    assert saved.status is ActionStatus.READY
    assert saved.done(receipt(), key=KEY, at=NOW).status is ActionStatus.WAITING_FOR_REVIEW


def test_after_an_unexpected_failure_the_same_arguments_can_still_run_again() -> None:
    running = correct(new_case().done(receipt("1"), key=KEY, at=NOW), NOW).start(at=NOW)
    checked = unexpected(lambda: running.done(receipt("2"), key=KEY, at=NOW))
    failed = unexpected(lambda: checked.failed(key=SECOND_KEY, at=NOW, comment="Refused"))

    assert correct(failed, NOW).status is ActionStatus.READY


# Room


def _start_until_full(case: ActionCase, stray_key: str | None = None) -> tuple[ActionCase, int]:
    """Start tries that never report. A failure with another key can come in after each."""
    for tries in range(200):
        try:
            case = case.start(at=NOW)
        except ActionLimitError:
            return case, tries
        if stray_key is not None:
            sent = NOW - timedelta(microseconds=tries)
            case = unexpected(
                lambda case=case, sent=sent: case.failed(key=stray_key, at=sent, comment="No")
            )
    pytest.fail("a case never runs out of room")


LARGE = {"text": "x" * 499_000}


@pytest.mark.parametrize("stray_key", [None, "case-9:1", "case-1:7", "\ud800"])
def test_every_open_try_has_room_for_its_result_whatever_else_comes_in(
    stray_key: str | None,
) -> None:
    case, tries = _start_until_full(new_case(), stray_key)

    case = case.reject(person="x" * 300, at=NOW, comment="😀" * 4000)
    for number in range(tries):
        case = unexpected(
            lambda case=case, number=number: case.done(
                receipt("😀" * 500 + str(number), LARGE), key=KEY, at=NOW, comment="😀" * 4000
            )
        ).approve(person="x" * 300, at=NOW, comment="😀" * 4000)

    assert tries > 20
    assert len(case.log) <= 100
    assert len(case.model_dump_json().encode()) <= 4_000_000
    receipts = [entry.receipt for entry in case.log if entry.receipt is not None]
    # None lost its reference, and the first has its old values.
    assert [saved.ref and saved.ref.source_id for saved in receipts] == [
        "😀" * 500 + str(number) for number in range(tries)
    ]
    assert receipts[0].previous == LARGE
    for saved in receipts:
        assert (saved.previous is None) == (saved.previous_left_out is not None)
    assert receipts[-1].previous_left_out is not None


def test_the_first_result_of_an_old_case_keeps_its_old_values_over_the_limit() -> None:
    stored = new_case().model_dump()
    (proposed,) = stored["log"]
    large = proposed | {"arguments": {"category": "x" * 5_000_000}}
    old = ActionCase.model_validate(stored | {"log": (large,)})

    saved = old.done(receipt("1", LARGE), key=KEY, at=NOW).log[-1].receipt

    assert saved is not None
    assert saved.previous == LARGE


def test_a_result_that_no_try_asked_for_does_not_take_the_room_of_an_open_one() -> None:
    case = new_case().start(at=NOW)
    for number in range(20):
        case = unexpected(
            lambda case=case, number=number: case.done(
                receipt(str(number), LARGE), key="case-9:1", at=NOW
            )
        )

    saved = unexpected(lambda: case.done(receipt("7", LARGE), key=KEY, at=NOW)).log[-1].receipt

    assert saved == receipt("7", LARGE)


def test_a_key_that_looks_like_the_one_of_a_try_does_not_give_its_room_back() -> None:
    case = new_case().start(at=NOW)
    forged = unexpected(lambda: case.failed(key=f'{KEY}". More', at=NOW, comment="No"))

    assert forged._open_tries().total() == 1
    answered = unexpected(lambda: case.failed(key=KEY, at=minute(-9), comment="No"))
    assert answered._open_tries().total() == 0


def test_a_try_that_finds_the_item_of_an_unexpected_result_finishes_the_case() -> None:
    early = unexpected(lambda: new_case(OPEN_TICKET).done(receipt("1"), key=KEY, at=NOW))
    started = early.approve(person="maria", at=NOW).start(at=minute(1))

    found = receipt("1").model_copy(update={"already_done": True})

    assert started.done(found, key=KEY, at=minute(2)).status is ActionStatus.FINISHED


@pytest.mark.parametrize("source_id", ["1", "\x00", None])
def test_a_result_sent_again_when_its_time_is_possible_is_recognised(
    source_id: str | None,
) -> None:
    started = new_case().start(at=NOW).start(at=NOW)

    def report(case: ActionCase, now: datetime) -> ActionCase:
        if source_id is None:
            return case.failed(key=KEY, at=minute(60), comment="Refused", clock=lambda: now)
        return case.done(receipt(source_id), key=KEY, at=minute(60), clock=lambda: now)

    saved = unexpected(lambda: report(started, NOW))

    with pytest.raises(ActionStateError, match="already in the log"):
        report(saved, minute(61))


@pytest.mark.parametrize("resent_key", [KEY, "\ud800"])
def test_an_old_failure_sent_again_with_another_text_gives_no_room_back(resent_key: str) -> None:
    case = new_case().start(at=NOW).failed(key=KEY, at=minute(1), comment="After 30 s")
    case = case.start(at=minute(2)).start(at=minute(2))
    for number in range(3):
        case = unexpected(
            lambda case=case, number=number: case.failed(
                key=resent_key, at=minute(1), comment=f"After {number} s"
            )
        )

    assert case._open_tries().total() == 2


@pytest.mark.parametrize("source_id", ["\u200b", "\x01", "\ufeff \u200b"])
def test_a_result_with_an_invisible_id_is_kept_for_a_person_to_check(source_id: str) -> None:
    saved = unexpected(lambda: new_case().start(at=NOW).done(receipt(source_id), key=KEY, at=NOW))

    assert saved.log[-1].receipt == receipt(source_id)


def test_the_error_says_what_to_do_with_a_result_that_does_not_fit() -> None:
    rejected = new_case().start(at=NOW).reject(person="maria", at=NOW)

    for report in (
        lambda: rejected.done(receipt(), key=KEY, at=NOW),
        lambda: rejected.failed(key=KEY, at=NOW, comment="Refused"),
    ):
        with pytest.raises(UnexpectedResultError, match="[Ss]ave the case that comes with this"):
            report()


def test_old_values_are_hashed_once_for_a_result_however_long_the_log_is(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = new_case()
    for number in range(40):
        case = unexpected(
            lambda case=case, number=number: case.done(
                receipt(str(number), LARGE), key="case-9:1", at=NOW
            )
        )
    hashed: list[int] = []

    def count(data: bytes) -> object:
        hashed.append(len(data))
        return sha256(data)

    monkeypatch.setattr(action_limits, "sha256", count)
    unexpected(lambda: case.done(receipt("new", LARGE), key="case-9:1", at=NOW))

    assert len(hashed) == 1


@pytest.mark.parametrize("times", [(minute(1), minute(60)), (minute(60), minute(1))])
@pytest.mark.parametrize("source_id", ["\x00", None])
def test_a_wrong_time_is_not_taken_for_the_time_at_which_it_came_in(
    source_id: str | None, times: tuple[datetime, datetime]
) -> None:
    case = new_case().start(at=NOW).start(at=NOW)

    for at in times:
        try:
            if source_id is None:
                case = case.failed(key=KEY, at=at, comment="No", clock=lambda: minute(1))
            else:
                case = case.done(receipt(source_id), key=KEY, at=at, clock=lambda: minute(1))
        except UnexpectedResultError as error:
            case = error.case

    assert len(case.log) == 5


@pytest.mark.parametrize("is_expected", [True, False])
def test_a_second_run_is_kept_when_its_old_values_were_too_large_to_compare(
    is_expected: bool,
) -> None:
    def report(case: ActionCase, letter: str, at: datetime) -> ActionCase:
        # Over the limit for reading old values, so not even their hash is kept.
        item = receipt(previous={"text": letter * 3_500_000})
        return case.done(item, key=KEY, at=at, clock=lambda: minute(5))

    case = new_case().start(at=NOW).start(at=NOW)
    if is_expected:
        first = report(case, "é", minute(1))
    else:
        case = case.reject(person="maria", at=NOW)
        first = unexpected(lambda: report(case, "é", minute(1)))
    with pytest.raises(ActionStateError, match="already in the log"):
        report(first, "é", minute(1))

    second = unexpected(lambda: report(first, "ö", minute(2)))

    assert len(second.log) == len(first.log) + 1


# Any order of steps

# An id of 500 emoji takes 6,000 bytes of JSON, and each comment of 4,000 takes 16,000 bytes.
SMALL_RESULT_AND_DECISION = 6_000 + 2 * 16_000


class Worker:
    """Takes random steps, and remembers each result of an action that ran."""

    def __init__(self, seed: int, *, strays: bool) -> None:
        self.random = random.Random(seed)  # noqa: S311
        self.strays = strays
        self.case = new_case(self.random.choice([SET_CATEGORY, OPEN_TICKET]))
        self.now = NOW
        # A source that seldom answers fills the case, and one that always does goes on for long.
        self.weights = (self.random.choice([3, 20]), self.random.choice([1, 9]), 1, int(strays), 2)
        self.keeps_going = self.random.random() < 0.7
        # The largest texts that are allowed, or short ones.
        self.comment, self.person, self.start_of_id = self.random.choice(
            [("😀" * 4000, "x" * 300, "😀" * 490), ("No", "maria", "")]
        )
        self.running: list[tuple[str, datetime]] = []
        self.reported: list[tuple[str, ActionReceipt | None, str, datetime]] = []
        # Each different result with its time. The same one can be delivered many times.
        self.expected: dict[Result, set[datetime]] = {}
        self.logged: list[Result | None] = []

    def step(self) -> None:
        self.now += timedelta(seconds=self.random.choice([0, 1, 60, 400, 4000]))
        take = self.random.choices(
            [self.start, self.report, self.report_again, self.stray, self.decide], self.weights
        )[0]
        take()
        self.check()

    def finish(self) -> None:
        """Every run that is still open reports after all."""
        while self.running:
            self.report()
            self.decide()
            self.check()

    def start(self) -> None:
        if self.case.status is not ActionStatus.READY:
            return
        try:
            self.case = self.case.start(at=self.now, clock=lambda: self.now)
        except ActionLimitError:
            return
        self.running.append((self.case.command().key, self.now))
        # Counted without the code under test: every open run needs a result and a decision.
        assert len(self.case.log) + 2 * len(self.running) <= MAX_STEPS
        needed = len(self.running) * SMALL_RESULT_AND_DECISION + len(json.dumps(LARGE))
        assert stored_bytes(self.case) + needed <= MAX_CASE_BYTES

    def report(self) -> None:
        if not self.running:
            return
        key, started = self.running.pop(self.random.randrange(len(self.running)))
        # Each run is stored with the time at which it ended, however late it is reported.
        at = self.random.choice(
            [started, self.now, self.now + timedelta(days=self.random.random())]
        )
        if self.random.random() < 0.3:
            self.deliver(key, None, self.random.choice(["", "Refused", "x" * 9000]), at)
        else:
            self.deliver(key, self.any_receipt(), self.comment, at)

    def report_again(self) -> None:
        if self.reported:
            self.deliver(*self.random.choice(self.reported))

    def stray(self) -> None:
        names = ["case-9:1", KEY, SECOND_KEY, '\ud800"', f'{KEY}". More']
        # With the key of an open run, it could not be told from the result of that run.
        open_keys = {key for key, _ in self.running}
        key = self.random.choice([name for name in names if name not in open_keys])
        if self.random.random() < 0.5:
            self.deliver(key, self.any_receipt(), self.comment, self.now)
        else:
            self.deliver(key, None, "", self.now)

    def decide(self) -> None:
        decisions = [
            lambda: self.case.approve(
                person=self.person, at=self.now, comment=self.comment, clock=self.clock
            ),
            lambda: self.case.reject(
                person=self.person, at=self.now, comment=self.comment, clock=self.clock
            ),
            lambda: self.case.correct(
                SET_CATEGORY if self.case.action == "set_category" else OPEN_TICKET,
                person=self.person,
                at=self.now,
                comment=self.comment,
                arguments={"category": str(self.random.random())},
                clock=self.clock,
            ),
        ]
        # Only a correction lets a case run again that has a result.
        decide = decisions[2] if self.keeps_going and self.random.random() < 0.9 else None
        try:
            self.case = (decide or self.random.choice(decisions))()
        except ActionStateError:
            return

    def clock(self) -> datetime:
        return self.now

    def any_receipt(self) -> ActionReceipt:
        previous = [
            None,
            {"category": "old"},
            LARGE,
            {"text": "x" * 600_000},
            {"deep": _mixed(40, [])},
        ]
        number = self.start_of_id + str(self.random.randrange(10**9))
        source_id = self.random.choice([number, number, "\x00", number * 99])
        return receipt(source_id, self.random.choice(previous))

    def deliver(self, key: str, item: ActionReceipt | None, comment: str, at: datetime) -> None:
        self.reported.append((key, item, comment, at))
        self.expected.setdefault(_result(_readable(key), item, comment), set()).add(at)
        try:
            if item is None:
                self.case = self.case.failed(key=key, at=at, comment=comment, clock=self.clock)
            else:
                self.case = self.case.done(item, key=key, at=at, comment=comment, clock=self.clock)
        except UnexpectedResultError as error:
            self.case = error.case
        except ActionStateError as error:
            assert str(error) == "this result is already in the log"  # noqa: PT017

    def check(self) -> None:
        """Count the steps for each result. One with a reference is the same at any time."""
        self.logged.extend(_logged_results(self.case, after=len(self.logged)))
        found = Counter(self.logged)
        for result, times in self.expected.items():
            assert found[result] >= (1 if result.ref else len(times))


class Result(NamedTuple):
    """What tells two results apart, beside their time."""

    command: str
    ref: SourceRef | None
    # The hash of the old values, or the comment of a failure.
    content: str | None
    has_receipt: bool


def _result(command: str, item: ActionReceipt | None, comment: str) -> Result:
    if item is None:
        # A comment after the note of the platform is cut off earlier.
        return Result(command, None, comment[:100], has_receipt=False)
    if item.previous_left_out is not None:
        return Result(command, item.ref, item.previous_left_out.sha256, has_receipt=True)
    previous = item.model_dump(mode="json")["previous"]
    stored = None if previous is None else json.dumps(previous, sort_keys=True).encode()
    content = None if stored is None else sha256(stored).hexdigest()
    return Result(command, item.ref, content, has_receipt=True)


def _readable(key: str) -> str:
    """The key as the note of the platform has it. Only one of the keys here is changed."""
    return storable_text(key, 300)


def _logged_results(case: ActionCase, after: int = 0) -> list[Result | None]:
    """The result in each step, or None for another step."""
    results: list[Result | None] = []
    version = 0
    for number, entry in enumerate(case.log):
        version += entry.arguments is not None
        if number < after:
            continue
        command, comment = f"case-1:{version}", entry.comment
        if entry.event is ActionEvent.UNEXPECTED:
            note = re.match(
                r'.*? It says "(?:done|failed)" for the command ("(?:[^"\\]|\\.)*")\.'
                r"(?: It was sent with the time \S+\.(?= |$))? ?",
                comment,
            )
            assert note is not None
            command, comment = json.loads(note[1]), comment[note.end() :]
        is_result = entry.event in {ActionEvent.DONE, ActionEvent.FAILED, ActionEvent.UNEXPECTED}
        results.append(_result(command, entry.receipt, comment) if is_result else None)
    return results


@pytest.mark.parametrize("seed", range(150))
@pytest.mark.parametrize("strays", [False, True])
def test_in_any_order_no_result_is_lost_and_no_try_starts_over_a_limit(
    seed: int, strays: bool
) -> None:
    worker = Worker(seed, strays=strays)

    for _ in range(120):
        worker.step()
    worker.finish()

    stored = ActionCase.model_validate_json(worker.case.model_dump_json())
    assert stored == worker.case
    assert _logged_results(stored) == worker.logged
    if not strays:
        assert len(worker.case.log) <= MAX_STEPS
        assert stored_bytes(worker.case) <= MAX_CASE_BYTES
