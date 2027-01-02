"""The sentences that code writes about a finished investigation. No model is needed for them."""

from datetime import UTC, datetime, timedelta

import pytest

from knowledge_platform.agent.claims import MAX_CLAIM_TEXT, MAX_SOURCES, Claim
from knowledge_platform.agent.sentences import write_sentences
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    Citation,
    DataAge,
    Investigation,
    Record,
    RecordCount,
    RecordEvidence,
    RecordQuery,
    SearchOutcome,
    SourceRef,
    say_time,
)

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
START = NOW - timedelta(hours=1)
QUERY = RecordQuery(
    access_labels=frozenset({"soc"}),
    source="sensors",
    occurred_from=START,
    occurred_before=NOW,
    limit=100,
)
RANGE = "about 11:00 to 12:00 UTC on 1 January 2027"
NONE = f"Sign-ins on 'mail-01', {RANGE}: no other records that this person may see."
MISSING = " Data of that time may be missing."


def record(source_id: str) -> Record:
    return Record(
        ref=SourceRef(source="sensors", instance="lab", source_id=source_id),
        kind="sign-in",
        title="Sign-in failed",
        occurred_at=START,
        access_label="soc",
        fields={},
    )


OWN = Citation(ref=record("own").ref)


def search(found_records: int, /, *, first: int = 0, **changes: object) -> SearchOutcome:
    """Finds `count` records, with the numbers from `first` on."""
    found = tuple(RecordEvidence(record=record(f"{first + n}")) for n in range(found_records))
    return SearchOutcome(
        **(
            {"search": QUERY, "count": found_records, "evidence": found, "known_until": NOW}
            | {"in_time": True, "description": "Sign-ins on 'mail-01'"}
            | changes
        )
    )


def counted(count: int) -> SearchOutcome:
    return search(0, count=count, search=RecordCount(query=QUERY))


def failed_search() -> SearchOutcome:
    return search(0, count=None, problem="secret")


def check(status: CheckStatus, *searches: SearchOutcome, **more: object) -> CheckResult:
    return CheckResult(
        **{"name": "nearby_name", "question": "Did it sign in?", "status": status}
        | {"searches": searches}
        | more
    )


def investigation(*results: CheckResult) -> Investigation:
    age = DataAge(checked_at=NOW, newest_visible=NOW, newest_in_place=NOW)
    return Investigation(record=record("own"), data_age=age, results=results, verdict="ask")


def claims(*results: CheckResult) -> tuple[tuple[Claim, ...], tuple[Claim, ...]]:
    sentences = write_sentences(investigation(*results))
    for claim in (*sentences.offered, *sentences.added):
        assert len(claim.checks) == 1
        assert claim.text.endswith(".")
        assert "nearby_name" not in claim.text
    return sentences.offered, sentences.added


def written(*results: CheckResult) -> tuple[list[str], list[str]]:
    """The texts that the model may choose from, and those that code always adds."""
    offered, added = claims(*results)
    return [claim.text for claim in offered], [claim.text for claim in added]


FOUND, NOTHING = CheckStatus.FOUND, CheckStatus.NOTHING_FOUND


@pytest.mark.parametrize(
    ("result", "offered"),
    [
        (check(FOUND, facts=("It is not in our list", "Level 5.")), 2),
        (check(FOUND, search(2)), [f"Sign-ins on 'mail-01', {RANGE}: 2 other records."]),
        (check(FOUND, search(1)), [f"Sign-ins on 'mail-01', {RANGE}: 1 other record."]),
        (check(NOTHING, search(0)), [NONE]),
        # A count cannot leave out the investigated record.
        (
            check(FOUND, counted(3)),
            [f"Sign-ins on 'mail-01', {RANGE}: 3 records, which can include this one."],
        ),
        (
            check(NOTHING, counted(0)),
            [f"Sign-ins on 'mail-01', {RANGE}: no records that this person may see."],
        ),
        # A check can fail to describe its search, and then the sentence must not say more.
        (
            check(NOTHING, search(0, description=None)),
            [
                'One search for "Did it sign in?",'
                f" {RANGE}: no other records that this person may see."
            ],
        ),
        (check(CheckStatus.DID_NOT_APPLY), []),
    ],
)
def test_each_result_of_a_full_check(result: CheckResult, offered: list[str] | int) -> None:
    texts, added = written(result)

    assert texts == (["It is not in our list.", "Level 5."] if offered == 2 else offered)
    assert added == []


def test_each_search_of_a_check_gets_a_sentence() -> None:
    """Otherwise only the searches that found nothing could be read."""
    result = check(
        FOUND,
        search(0, description="Failed sign-ins"),
        search(12, description="Commands"),
        facts=("A fact",),
    )

    assert written(result) == (
        [
            "A fact.",
            f"Failed sign-ins, {RANGE}: no other records that this person may see.",
            f"Commands, {RANGE}: 12 other records.",
        ],
        [],
    )


PARTLY = 'The check "Did it sign in?" did not run in full.'
FAILED = 'The check "Did it sign in?" failed. Its question is not answered.'


@pytest.mark.parametrize(
    ("result", "offered", "added"),
    [
        (check(CheckStatus.FAILED, problem="secret"), [], FAILED),
        (check(CheckStatus.FAILED, failed_search()), [], FAILED),
        (
            check(CheckStatus.FAILED, failed_search(), facts=("A fact",)),
            ["A fact."],
            f"{PARTLY} Of its searches, 1 of 1 failed.",
        ),
        (
            check(CheckStatus.FAILED, failed_search(), search(0), facts=("A fact",)),
            ["A fact.", NONE],
            f"{PARTLY} Of its searches, 1 of 2 failed.",
        ),
        (
            check(CheckStatus.FAILED, failed_search(), search(2)),
            [f"Sign-ins on 'mail-01', {RANGE}: 2 other records."],
            f"{PARTLY} Of its searches, 1 of 2 failed. At least 2 other records were read.",
        ),
        (
            check(FOUND, search(100, has_more=True), facts=("A fact",)),
            ["A fact."],
            f"{PARTLY} Of its searches, 1 of 1 found more than could be read. At least 100 other"
            " records were read.",
        ),
        (
            check(FOUND, search(1, unreadable=3), search(0)),
            [NONE],
            f"{PARTLY} 3 records could not be read. At least 1 other record was read.",
        ),
        # The same record in two searches was read once.
        (
            check(FOUND, search(5, has_more=True), search(7, first=3, has_more=True)),
            [],
            f"{PARTLY} Of its searches, 2 of 2 found more than could be read. At least 10 other"
            " records were read.",
        ),
    ],
)
def test_a_check_that_is_not_full_keeps_what_it_has(
    result: CheckResult, offered: list[str], added: str
) -> None:
    assert written(result) == (offered, [added])


def test_a_check_that_reports_a_problem_is_added_whatever_its_status() -> None:
    """A pack can keep a crash away from the verdict, but not from the reader."""
    crashed = check(FOUND, problem="KeyError", facts=("Could not be worked out: KeyError",))

    assert written(crashed) == ([], [FAILED])


@pytest.mark.parametrize("count", [0, 2])
@pytest.mark.parametrize(
    ("known", "addition"),
    [
        (
            NOW - timedelta(minutes=5),
            " Data after 11:55 UTC on 1 January 2027 may be missing.",
        ),
        (START, MISSING),
        (None, MISSING),
    ],
)
def test_a_result_says_up_to_when_it_is_known(
    known: datetime | None, addition: str, count: int
) -> None:
    ((text,), _) = written(check(FOUND if count else NOTHING, search(count, known_until=known)))

    assert text.endswith(f".{addition}")
    assert text.startswith(f"Sign-ins on 'mail-01', {RANGE}: ")


@pytest.mark.parametrize(
    ("changes", "told"),
    [
        ({"occurred_from": None}, "until about 12:00 UTC on 1 January 2027:"),
        ({"occurred_before": NOW + timedelta(hours=1)}, f"{RANGE}: no other records"),
        ({"occurred_before": NOW + timedelta(hours=1)}, "The time until 13:00 UTC on 1 January"),
        # Nothing later than the moment of the check was searched.
        ({"occurred_before": None}, RANGE),
    ],
)
def test_a_search_without_a_start_or_an_end(changes: dict, told: str) -> None:
    query = QUERY.model_copy(update=changes)
    ((text,), _) = written(check(NOTHING, search(0, search=query)))

    assert told in text


@pytest.mark.parametrize(
    ("start", "told"),
    [
        # The clock of the source runs ahead of ours.
        (NOW + timedelta(minutes=2), "from about 12:02 UTC on 1 January 2027"),
        (NOW + timedelta(seconds=3), "from about 12:00 UTC on 1 January 2027"),
        (NOW, "from about 12:00 UTC on 1 January 2027"),
    ],
)
@pytest.mark.parametrize("before_the_minute", [timedelta(0), timedelta(seconds=2)])
def test_a_range_never_runs_backwards(
    start: datetime, told: str, before_the_minute: timedelta
) -> None:
    query = QUERY.model_copy(
        update={"occurred_from": start, "occurred_before": start + timedelta(hours=1)}
    )
    result = check(NOTHING, search(0, search=query, known_until=NOW))
    age = DataAge(checked_at=NOW - before_the_minute, newest_visible=None, newest_in_place=None)
    found = investigation(result).model_copy(update={"data_age": age})
    (claim,) = write_sentences(found).offered

    assert claim.text == (
        f"Sign-ins on 'mail-01', {told}: no other records that this person may see."
        f" The time until {say_time(start + timedelta(hours=1))} was not over yet.{MISSING}"
    )


# The sources


def test_a_sentence_about_a_search_names_what_it_found() -> None:
    (two, none, many), _ = claims(check(FOUND, search(2), search(0), search(30)))

    assert two.citations == tuple(Citation(ref=record(name).ref) for name in "01")
    assert none.citations == ()
    assert len(many.citations) == MAX_SOURCES


def test_a_fact_names_the_record_and_what_else_it_was_read_from() -> None:
    others = tuple(Citation(ref=record(f"{number}").ref) for number in range(30))
    (fact,), _ = claims(check(FOUND, facts=("A fact",)))
    (rich,), _ = claims(check(FOUND, facts=("A fact",), sources=others))

    assert fact.citations == (OWN,)
    assert rich.citations == (OWN, *others[: MAX_SOURCES - 1])


def test_an_added_sentence_names_what_was_read() -> None:
    _, (added,) = claims(check(FOUND, search(1, has_more=True)))

    assert added.citations == (Citation(ref=record("0").ref),)


# Text of other people


@pytest.mark.parametrize(
    ("hidden", "shown"),
    [
        (chr(0x0A), "[U+000A]"),
        (chr(0x202E), "[U+202E]"),
        (chr(0x2028) * 2, "[U+2028 x 2]"),
        (" " * 300, "[U+0020 x 300]"),
        (chr(0x2800) * 300, "[U+2800 x 300]"),
        (chr(0x3164) * 300, "[U+3164 x 300]"),
        (chr(0xA0), "[U+00A0]"),
        (chr(0xFE0F), "[U+FE0F]"),
        ("  ", "  "),
    ],
)
def test_text_that_nobody_sees_is_written_out(hidden: str, shown: str) -> None:
    # Otherwise a title could start a text that looks like another sentence of ours.
    told = f"/a{hidden}The check found none"
    described = search(0, description=told)
    (fact, count), _ = written(check(NOTHING, described, facts=(told,)))

    assert fact == f"/a{shown}The check found none."
    assert count.startswith(f"/a{shown}The check found none, about")


@pytest.mark.parametrize(
    ("fact", "length"),
    [("b" * MAX_CLAIM_TEXT, 1_001), ("b" * 2_000 + ".", 2_001), ("x" + "\n\t" * 120, 1_922)],
)
def test_a_fact_that_is_too_long_is_not_cut(fact: str, length: int) -> None:
    fits = "a" * (MAX_CLAIM_TEXT - 1)
    (first, second), _ = written(check(FOUND, facts=(fits, fact)))

    assert first == f"{fits}."
    assert second == (
        f"A result of this check is too long to show here: {length} characters, and 1000 fit."
    )


def test_a_very_long_question_is_cut_and_says_so() -> None:
    _, (added,) = written(check(CheckStatus.FAILED, question="Did it sign in, " * 1_000))

    assert added.startswith('The check "Did it sign in, Did')
    assert added.endswith('..." failed. Its question is not answered.')


def test_the_same_investigation_gives_the_same_sentences() -> None:
    results = (
        check(FOUND, search(2), facts=("One", "Two")),
        check(CheckStatus.FAILED, name="other"),
    )
    same = Investigation.model_validate_json(investigation(*results).model_dump_json())

    assert write_sentences(investigation(*results)) == write_sentences(same)
