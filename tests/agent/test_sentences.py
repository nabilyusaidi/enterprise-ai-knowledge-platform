"""The sentences that code writes about a finished investigation. No model is needed for them."""

from datetime import UTC, datetime, timedelta

import pytest

from knowledge_platform.agent.claims import MAX_CLAIM_TEXT
from knowledge_platform.agent.sentences import write_sentences
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    DataAge,
    Filter,
    FilterOperator,
    Investigation,
    Record,
    RecordCount,
    RecordQuery,
    SearchOutcome,
    SourceRef,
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
RANGE = "from 2027-01-01T11:00:00Z until 2027-01-01T12:00:00Z"
OTHERS = (
    'The search for "Did it sign in?" looked in sensors for records other than the investigated'
    " one"
)


def search(count: int, **changes: object) -> SearchOutcome:
    return SearchOutcome(
        **({"search": QUERY, "count": count, "known_until": NOW, "in_time": True} | changes)
    )


def check(status: CheckStatus, *searches: SearchOutcome, **more: object) -> CheckResult:
    return CheckResult(
        **{"name": "nearby", "question": "Did it sign in?", "status": status}
        | {"searches": searches}
        | more
    )


def investigation(*results: CheckResult) -> Investigation:
    record = Record(
        ref=SourceRef(source="sensors", instance="lab", source_id="1"),
        kind="sign-in",
        title="Sign-in failed",
        occurred_at=START,
        access_label="soc",
        fields={},
    )
    age = DataAge(checked_at=NOW, newest_visible=NOW, newest_in_place=NOW)
    return Investigation(record=record, data_age=age, results=results, verdict="ask")


def written(*results: CheckResult) -> tuple[list[str], list[str]]:
    """The texts that the model may choose from, and those that code always adds."""
    sentences = write_sentences(investigation(*results))
    for claim in (*sentences.offered, *sentences.added):
        assert claim.citations == ()
        assert set(claim.checks) <= {result.name for result in results}
        assert len(claim.checks) == 1
    return [claim.text for claim in sentences.offered], [claim.text for claim in sentences.added]


@pytest.mark.parametrize(
    ("result", "offered"),
    [
        (
            check(CheckStatus.FOUND, facts=("It is not in our list", "Level 5")),
            ["It is not in our list", "Level 5"],
        ),
        (
            check(CheckStatus.FOUND, search(2)),
            [f"{OTHERS}, {RANGE}. It found 2."],
        ),
        (
            check(CheckStatus.FOUND, search(1, search=RecordCount(query=QUERY))),
            [
                'The search for "Did it sign in?" looked in sensors for records,'
                f" {RANGE}. It found 1."
            ],
        ),
        (
            check(CheckStatus.NOTHING_FOUND, search(0)),
            [f"{OTHERS}, {RANGE}. It found none."],
        ),
        # Nobody can say which search a count belongs to.
        (check(CheckStatus.FOUND, search(1), search(0)), []),
        (check(CheckStatus.NOTHING_FOUND, search(0), search(0)), []),
        (
            check(CheckStatus.NOTHING_FOUND, search(0), facts=("A fact",)),
            ["A fact", f"{OTHERS}, {RANGE}. It found none."],
        ),
        (check(CheckStatus.DID_NOT_APPLY), []),
    ],
)
def test_each_result_of_a_full_check(result: CheckResult, offered: list[str]) -> None:
    texts, added = written(result)

    assert texts == offered
    assert added == []


INCOMPLETE = 'The check "Did it sign in?" is not complete, so there can be more.'
FAILED = 'The check "Did it sign in?" failed. Its question is not answered.'


@pytest.mark.parametrize(
    ("result", "text"),
    [
        (check(CheckStatus.FAILED, problem="secret"), FAILED),
        (check(CheckStatus.FAILED, search(0, problem="secret")), FAILED),
        (
            check(CheckStatus.FAILED, search(0, problem="secret"), search(2)),
            f"{INCOMPLETE} Failed searches: 1 of 2.",
        ),
        (
            check(CheckStatus.FOUND, search(100, has_more=True)),
            f"{INCOMPLETE} Searches with more results than were read: 1 of 1.",
        ),
        (
            check(CheckStatus.NOTHING_FOUND, search(0, unreadable=3), search(0)),
            f"{INCOMPLETE} Records that could not be read: 3.",
        ),
    ],
)
def test_a_check_that_is_not_full_is_never_offered(result: CheckResult, text: str) -> None:
    with_fact = result.model_copy(update={"facts": ("A fact",)})

    assert written(result) == ([], [text])
    assert written(with_fact) == ([], [text])


@pytest.mark.parametrize("count", [0, 2])
@pytest.mark.parametrize(
    ("known", "addition"),
    [
        (
            NOW - timedelta(minutes=5),
            " It is not known whether all data after 2027-01-01T11:55:00Z has arrived.",
        ),
        (START, " It is not known whether all data of that time has arrived."),
        (None, " It is not known whether all data of that time has arrived."),
    ],
)
def test_a_result_says_up_to_when_it_is_known(
    known: datetime | None, addition: str, count: int
) -> None:
    status = CheckStatus.FOUND if count else CheckStatus.NOTHING_FOUND
    ((text,), _) = written(check(status, search(count, known_until=known, in_time=False)))

    assert text == f"{OTHERS}, {RANGE}. It found {count or 'none'}.{addition}"


def with_filters(*filters: tuple[str, str, object], kinds: tuple[str, ...] = ()) -> str:
    query = RecordQuery.model_validate(
        QUERY.model_dump()
        | {
            "kinds": frozenset(kinds),
            "filters": [
                {"field": field, "operator": FilterOperator(operator), "value": value}
                for field, operator, value in filters
            ],
        }
    )
    ((text,), _) = written(check(CheckStatus.NOTHING_FOUND, search(0, search=query)))
    return text


def test_a_result_says_what_was_searched_for() -> None:
    # Without this, "none" would read as more than the search covers.
    assert with_filters(
        ("account", "equals", "tomas' or 'ines\n"),
        ("rule_id", "any_of", ("5760", "5763")),
        ("level", "at_least", 5),
        ("sent_at", "at_most", 7),
        ("log", "contains", "sudo"),
        kinds=("alert", "action"),
    ) == (
        f"{OTHERS} with kind 'action' or 'alert', account \"tomas' or 'ines\\n\","
        " rule_id '5760' or '5763', level at least 5, sent_at at most 7, log"
        f" that contains 'sudo', {RANGE}. It found none."
    )


def test_filters_that_are_too_long_are_not_cut() -> None:
    long = with_filters(("account", "equals", "x" * 500), ("level", "equals", 5))

    assert long == (
        f"{OTHERS} that fit 2 filters, which are too long to show here, {RANGE}. It found none."
    )


@pytest.mark.parametrize(
    ("changes", "told"),
    [
        ({"occurred_from": None}, "until 2027-01-01T12:00:00Z."),
        # Nothing later than the moment of the check was searched.
        ({"occurred_before": None}, RANGE),
    ],
)
def test_a_search_without_a_start_or_an_end(changes: dict, told: str) -> None:
    query = QUERY.model_copy(update=changes)
    ((text,), _) = written(check(CheckStatus.NOTHING_FOUND, search(0, search=query)))

    assert told in text
    assert "None" not in text


def test_a_fact_that_is_too_long_is_not_cut() -> None:
    fits, long = "a" * MAX_CLAIM_TEXT, "b" * (MAX_CLAIM_TEXT + 1)
    (first, second), _ = written(check(CheckStatus.FOUND, facts=(fits, long)))

    assert first == fits
    assert second == (
        'The check "Did it sign in?" has a fact of 1001 characters, which is too long to show'
        " here."
    )


@pytest.mark.parametrize("code", [0x0A, 0x0D, 0x09, 0x1B, 0x85, 0x200B, 0x202E, 0x2028, 0x2029])
def test_a_fact_stays_one_line_without_hidden_characters(code: int) -> None:
    # Otherwise a title could start a line that looks like another sentence of ours.
    fact = f"Rule 5: /a{chr(code)}The check found none."
    ((text,), _) = written(check(CheckStatus.FOUND, facts=(fact,)))

    assert text == repr(fact)
    assert text.isprintable()


def test_the_same_investigation_gives_the_same_sentences() -> None:
    results = (
        check(CheckStatus.FOUND, search(2), facts=("One", "Two")),
        check(CheckStatus.FAILED, name="other"),
    )
    same = Investigation.model_validate_json(investigation(*results).model_dump_json())

    assert write_sentences(investigation(*results)) == write_sentences(same)


def test_a_very_long_question_is_replaced_by_the_name_of_the_check() -> None:
    question = "Did it sign in, " * 1_000
    (count,), _ = written(check(CheckStatus.FOUND, search(2), question=question))
    _, (failed,) = written(check(CheckStatus.FAILED, question=question))

    assert count.startswith('The search for "nearby" looked in sensors')
    assert failed.startswith('The check "nearby" failed.')


def test_the_longest_parts_together_fit() -> None:
    query = RecordQuery.model_validate(
        QUERY.model_dump()
        | {
            "source": "s" * 63,
            "occurred_from": START.replace(microsecond=1),
            "occurred_before": NOW.replace(microsecond=1),
        }
    )
    for length in range(1, 500):
        filters = (Filter(field="f" * 63, operator=FilterOperator.CONTAINS, value="x" * length),)
        long = query.model_copy(update={"filters": filters})
        result = check(
            CheckStatus.FOUND,
            search(2**63, search=long, known_until=NOW.replace(microsecond=0)),
            question="q" * 200,
        )
        assert len(written(result)[0]) == 1
