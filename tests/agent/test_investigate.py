"""The engine, with a made-up pack for sensors. Nothing here knows about a real source."""

import asyncio
import logging
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta

import pytest
from fake_retriever import FakeRetriever

from knowledge_platform.agent import TIME_LIMIT, investigate
from knowledge_platform.core import (
    AccessLabelError,
    CaseFile,
    Check,
    CheckInput,
    Checklist,
    CheckPlan,
    CheckResult,
    CheckStatus,
    Citation,
    Conclusion,
    DataAge,
    FieldList,
    FieldSpec,
    FieldType,
    Filter,
    FilterOperator,
    Guide,
    Investigation,
    Proof,
    Record,
    RecordCount,
    RecordEvidence,
    RecordQuery,
    RetrievalError,
    Rule,
    SearchResults,
    SourceRef,
    TemporaryRetrievalError,
    Verdict,
    VerdictRules,
)
from knowledge_platform.core.retrieval import DocumentQuery

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
LABELS = frozenset({"soc"})
FIELDS = FieldList(
    specs=(FieldSpec(name="room", type=FieldType.TEXT, description="Room", filterable=True),)
)
# The search of a test is known by its limit, and 1 is the search for the newest record.
FIRST, SECOND = 10, 11
LONG_AGO = NOW - timedelta(minutes=120)
AGE = DataAge(checked_at=NOW, newest_visible=NOW, newest_in_place=NOW)
# The whole text, because a crash also says "unexpectedly".
WRONG_TYPE = "The search returned something unexpected"
COVERED = "This covers only records that this person may see."


def minutes(count: float) -> timedelta:
    return timedelta(minutes=count)


def reading(
    source_id: str = "start",
    *,
    occurred_at: datetime = LONG_AGO,
    room: str | None = "cellar",
    label: str = "soc",
) -> Record:
    return Record(
        ref=SourceRef(source="sensors", instance="lab", source_id=source_id),
        kind="reading",
        title="Too warm",
        occurred_at=occurred_at,
        access_label=label,
        fields={} if room is None else {"room": room},
    )


START = reading()
RECENT = reading("recent", occurred_at=NOW - minutes(1))


def results(*records: Record, **changes: object) -> SearchResults[RecordEvidence]:
    evidence = tuple(RecordEvidence(record=record) for record in records)
    return SearchResults[RecordEvidence](evidence=evidence, **({"has_more": False} | changes))


class Sensors(FakeRetriever):
    """Gives the prepared answer for a search with that limit, or searches its records."""

    def __init__(
        self,
        records: Iterable[Record] = (START, RECENT),
        answers: Mapping[int, object] | None = None,
    ) -> None:
        super().__init__(FIELDS, records)
        self.answers = dict(answers or {})
        self.asked: list[RecordQuery] = []

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
        self.asked.append(query)
        return self._prepared(query) or await super().search_records(query)

    async def count_records(self, query: RecordQuery) -> int:
        self.asked.append(query)
        if query.limit in self.answers:
            return self._prepared(query)
        return await super().count_records(query)

    def _prepared(self, query: RecordQuery) -> object:
        answer = self.answers.get(query.limit)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def query(limit: int = FIRST, *, room: str | None = "cellar", **changes: object) -> RecordQuery:
    filters = (
        () if room is None else (Filter(field="room", operator=FilterOperator.EQUALS, value=room),)
    )
    return RecordQuery(
        **(
            {"access_labels": LABELS, "source": "sensors", "filters": filters, "limit": limit}
            | changes
        )
    )


def check(
    *searches: RecordQuery | RecordCount,
    name: str = "nearby",
    facts: tuple[str, ...] = (),
) -> Check:
    plan = CheckPlan(facts=facts, searches=searches)
    return Check(name=name, question="What else?", planner=lambda given: plan)


def rule(
    name: str,
    judge: Callable[[CaseFile], object] | None = None,
    *,
    needs: tuple[str, ...] = (),
    checks: tuple[str, ...] = (),
) -> Rule:
    """A rule that is met by the investigated record, unless `judge` says otherwise."""

    def met(case: CaseFile) -> Proof:
        return Proof(reason=f"{name} fits", citations=(cite(case.record),), checks=checks)

    return Rule(name=name, description="x", needs=frozenset(needs), judge=judge or met)


def never(case: CaseFile) -> None:
    return None


def crash(case: CaseFile) -> Proof:
    raise KeyError("secret-value")


def cite(record: Record) -> Citation:
    return Citation(ref=record.ref)


PATTERN = rule("test_run", needs=("nearby",))


def run(
    *checks: Check,
    retriever: Sensors | None = None,
    record: Record = START,
    harmful: tuple[Rule, ...] = (),
    harmless: tuple[Rule, ...] = (PATTERN,),
    blocks: tuple[Rule, ...] = (),
    data_age: DataAge | None = None,
    place_field: str | None = "room",
    time_limit: timedelta = TIME_LIMIT,
    order: Callable[[Record], tuple[str, ...]] | None = None,
    conclude: Callable[[Record], Conclusion] | None = None,
) -> Investigation:
    checklist = Checklist(
        source="sensors",
        kind="reading",
        checks=checks or (check(query()),),
        verdicts=tuple(Verdict(name=name, description="x") for name in ("fault", "normal", "ask")),
        rules=VerdictRules(
            harmful_verdict="fault",
            harmless_verdict="normal",
            undecided_verdict="ask",
            harmful=harmful,
            harmless=harmless,
            blocks=blocks,
        ),
        place_field=place_field,
        order=order,
        conclude=conclude,
        instructions="Judge the reading.",
    )
    return asyncio.run(
        investigate(
            record,
            checklist,
            retriever or Sensors(),
            LABELS,
            checked_at=NOW,
            data_age=data_age,
            time_limit=time_limit,
        )
    )


# Before the checks


def test_a_record_the_person_may_not_see_is_refused_before_any_search() -> None:
    retriever = Sensors()

    with pytest.raises(AccessLabelError):
        run(retriever=retriever, record=reading(label="hr"))

    assert retriever.asked == []


def test_a_checklist_without_rules_or_for_another_kind_is_refused() -> None:
    checklist = Checklist(
        source="sensors",
        kind="reading",
        checks=(check(),),
        verdicts=(Verdict(name="a", description="x"), Verdict(name="b", description="x")),
        instructions="x",
    )
    other = START.model_copy(update={"kind": "other"})

    with pytest.raises(ValueError, match="no rules"):
        asyncio.run(investigate(START, checklist, Sensors(), LABELS, checked_at=NOW))
    with pytest.raises(ValueError, match="another kind"):
        run(record=other)


# Age of the data


def test_the_newest_record_is_looked_up_for_all_places_and_for_this_one() -> None:
    elsewhere = reading("other", occurred_at=NOW - minutes(2), room="attic")
    retriever = Sensors((START, RECENT, elsewhere, reading("old", room="attic")))

    age = run(retriever=retriever).data_age

    assert (age.newest_visible, age.newest_in_place) == (RECENT.occurred_at, RECENT.occurred_at)
    assert [(item.limit, len(item.filters)) for item in retriever.asked[:2]] == [(1, 0), (1, 1)]


@pytest.mark.parametrize(
    ("ahead", "known"), [(minutes(5), True), (minutes(5) + timedelta(seconds=1), False)]
)
def test_a_time_far_in_the_future_is_not_believed(ahead: timedelta, known: bool) -> None:
    age = run(retriever=Sensors((reading("x", occurred_at=NOW + ahead),))).data_age

    assert (age.newest_visible is not None) is known


@pytest.mark.parametrize(
    "answer",
    [
        results(unreadable=1),
        RetrievalError("refused"),
        RuntimeError("secret-value"),
        "not a result",
    ],
)
def test_a_newest_record_that_cannot_be_read_is_not_known(answer: object) -> None:
    result = run(retriever=Sensors(answers={1: answer}))

    assert (result.data_age.newest_visible, result.data_age.newest_in_place) == (None, None)
    assert result.verdict == "ask"
    assert "not known" in result.warnings[0]
    assert "secret-value" not in str(result)


def test_without_any_record_the_age_is_not_known() -> None:
    assert run(retriever=Sensors(())).data_age.newest_visible is None


def test_a_record_without_a_place_has_no_age_for_one() -> None:
    result = run(check(query(room=None)), record=reading(room=None))

    assert result.data_age.newest_in_place is None
    assert result.verdict == "normal"
    assert run(check(query(room=None)), place_field=None).data_age.newest_in_place is None


def test_a_given_age_is_used_and_not_measured() -> None:
    age = DataAge(checked_at=NOW, newest_visible=NOW, newest_in_place=NOW)
    retriever = Sensors()

    assert run(retriever=retriever, data_age=age).data_age == age
    assert [item.limit for item in retriever.asked] == [FIRST]
    with pytest.raises(ValueError, match="another time"):
        run(data_age=age.model_copy(update={"checked_at": NOW - minutes(1)}))


@pytest.mark.parametrize(("old", "warned"), [(59, False), (60, False), (61, True)])
def test_old_data_gives_a_warning(old: int, warned: bool) -> None:
    newest = reading("newest", occurred_at=NOW - minutes(old))

    warnings = run(retriever=Sensors((START, newest))).warnings

    assert len(warnings) == (2 if warned else 1)
    assert warnings[-1] == COVERED
    if warned:
        assert "all places" in warnings[0]
        for reason in ("quiet", "stopped arriving", "hidden"):
            assert reason in warnings[0]


def test_a_silent_place_is_told_apart_from_silence_everywhere() -> None:
    elsewhere = reading("other", occurred_at=NOW, room="attic")

    result = run(retriever=Sensors((START, elsewhere)))

    assert "this place" in result.warnings[0]
    assert result.verdict == "ask"


# Checks and searches


def test_a_check_gets_what_the_ones_before_it_found_each_once() -> None:
    seen: list[CheckInput] = []

    def watch(given: CheckInput) -> CheckPlan:
        seen.append(given)
        return CheckPlan()

    last = Check(name="last", question="?", planner=watch)
    other = reading("other", occurred_at=NOW - minutes(2))
    retriever = Sensors((START, other, RECENT))
    result = run(check(query()), check(query(), name="again"), last, retriever=retriever)

    assert {record.ref for record in seen[0].earlier} == {other.ref, RECENT.ref}
    assert len(seen[0].earlier) == 2
    assert seen[0].checked_at == NOW
    assert [item.name for item in result.results] == ["nearby", "again", "last"]


def test_the_checks_run_in_the_order_the_checklist_gives() -> None:
    retriever = Sensors()
    checks = (check(query()), check(query(SECOND), name="urgent"))
    result = run(
        *checks, retriever=retriever, order=lambda record: ("urgent", "nearby"), data_age=AGE
    )

    assert [item.name for item in result.results] == ["urgent", "nearby"]
    assert [item.limit for item in retriever.asked] == [SECOND, FIRST]
    assert result.warnings == (COVERED,)


@pytest.mark.parametrize(
    "order",
    [crash, lambda record: ("urgent",), lambda record: {"urgent", "nearby"}],
    ids=["crash", "too few", "a set"],
)
def test_a_wrong_order_gives_a_warning_and_every_check_still_runs(
    order: Callable[[Record], tuple[str, ...]], caplog: pytest.LogCaptureFixture
) -> None:
    result = run(check(query()), check(query(SECOND), name="urgent"), order=order)

    assert [item.name for item in result.results] == ["nearby", "urgent"]
    assert "listed order" in result.warnings[-1]
    assert "Order of the checks failed" in caplog.text
    assert "secret-value" not in caplog.text + str(result)


@pytest.mark.parametrize(
    ("given", "answers"),
    [
        (check(), {}),
        (check(query()), {}),
        (check(query(room="nowhere")), {}),
        (check(query()), {FIRST: RetrievalError("x")}),
        (Check(name="nearby", question="?", planner=crash), {}),
    ],
    ids=["did not apply", "found", "nothing found", "failed", "crashed"],
)
def test_a_check_can_describe_every_result(given: Check, answers: dict[int, object]) -> None:
    def describe(record: Record, result: CheckResult) -> str:
        return f"{record.title}: {result.status}"

    told = given.model_copy(update={"describe": describe})
    (plain,) = run(given, retriever=Sensors(answers=answers)).results
    (result,) = run(told, retriever=Sensors(answers=answers)).results

    assert plain.text is None
    assert result == plain.model_copy(update={"text": f"Too warm: {plain.status}"})


@pytest.mark.parametrize(
    "describe",
    [lambda record, result: {}["secret-value"], lambda record, result: None, lambda *_: " "],
    ids=["crash", "nothing", "blank"],
)
def test_a_text_that_cannot_be_made_changes_nothing_else(
    describe: Callable[[Record, CheckResult], str], caplog: pytest.LogCaptureFixture
) -> None:
    told = check(query()).model_copy(update={"describe": describe})
    (plain,) = run(check(query())).results
    (result,) = run(told).results

    assert "could not be put into words" in str(result.text)
    assert result.model_copy(update={"text": None}) == plain
    assert "Text failed check=nearby" in caplog.text
    assert "secret-value" not in caplog.text + str(result)


@pytest.mark.parametrize(
    ("given", "answers", "status"),
    [
        (check(), {}, CheckStatus.DID_NOT_APPLY),
        (check(facts=("Level 5",)), {}, CheckStatus.FOUND),
        (check(query()), {}, CheckStatus.FOUND),
        (check(query(room="nowhere")), {}, CheckStatus.NOTHING_FOUND),
        (check(query(room="nowhere"), facts=("x",)), {}, CheckStatus.NOTHING_FOUND),
        (check(RecordCount(query=query())), {}, CheckStatus.FOUND),
        (check(RecordCount(query=query(room="nowhere"))), {}, CheckStatus.NOTHING_FOUND),
        (check(query()), {FIRST: results(unreadable=2)}, CheckStatus.FAILED),
        (check(query(), query(SECOND)), {SECOND: RetrievalError("x")}, CheckStatus.FAILED),
    ],
)
def test_the_status_of_a_check(
    given: Check, answers: dict[int, object], status: CheckStatus
) -> None:
    assert run(given, retriever=Sensors(answers=answers)).results[0].status is status


def test_a_result_keeps_the_words_and_the_sources_of_its_plan() -> None:
    source = cite(RECENT)
    plan = CheckPlan(
        facts=("A fact",),
        searches=(query(), query(SECOND)),
        descriptions=("First", "Second"),
        sources=(source,),
    )
    broken = CheckPlan(facts=("It failed",), problem="KeyError")
    answers = {SECOND: TemporaryRetrievalError("Busy")}
    checks = (
        Check(name=name, question="What else?", planner=lambda _, plan=plan: plan)
        for name, plan in (("a", plan), ("b", broken))
    )
    results = run(*checks, retriever=Sensors(answers=answers), harmless=()).results

    assert [search.description for search in results[0].searches] == ["First", "Second"]
    assert results[0].sources == (source,)
    # Not "failed", because that would be named as missing for the verdict.
    assert (results[1].status, results[1].problem) == (CheckStatus.FOUND, "KeyError")


def test_a_failed_search_does_not_stop_the_others_of_its_check() -> None:
    answers = {FIRST: TemporaryRetrievalError("x")}

    result = run(check(query(), query(SECOND)), retriever=Sensors(answers=answers)).results[0]

    assert result.searches[0].problem is not None
    assert result.searches[1].problem is None
    assert {record.ref for record in result.records} == {RECENT.ref}
    assert result.known_until is None


@pytest.mark.parametrize(
    ("search", "answer", "problem"),
    [
        (query(), RetrievalError("secret-value"), "refused"),
        (query(), TemporaryRetrievalError("secret-value"), "Try again later"),
        (query(), RuntimeError("secret-value"), "RuntimeError"),
        (query(), ["secret-value"], WRONG_TYPE),
        (
            query(),
            SearchResults.model_construct(evidence=("secret-value",), has_more=False),
            WRONG_TYPE,
        ),
        (query(), results(reading("secret-value", label="hr")), "may not see"),
        (RecordCount(query=query()), True, WRONG_TYPE),
        (RecordCount(query=query()), -1, WRONG_TYPE),
        (RecordCount(query=query()), "3", WRONG_TYPE),
        (RecordCount(query=query()), None, WRONG_TYPE),
    ],
)
def test_a_failed_search_says_why_without_any_content(
    search: RecordQuery | RecordCount,
    answer: object,
    problem: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.DEBUG):
        result = run(check(search), retriever=Sensors(answers={FIRST: answer}))

    outcome = result.results[0].searches[0]
    assert result.results[0].status is CheckStatus.FAILED
    assert problem in str(outcome.problem)
    assert outcome.evidence == ()
    assert result.verdict == "ask"
    assert "nearby" in caplog.text
    assert "secret-value" not in caplog.text + str(result)


def test_a_check_that_asks_for_the_removed_document_search_is_refused() -> None:
    """The plan of a check can still hold such a search, but nothing can run it."""
    documents = DocumentQuery(access_labels=LABELS, text="brute force", limit=5)
    sensors = Sensors()

    result = run(check(documents), check(query(), name="other"), retriever=sensors)

    refused, other = result.results
    assert (refused.status, other.status) == (CheckStatus.FAILED, CheckStatus.FOUND)
    assert refused.searches[0].problem == "The search was refused"
    assert documents not in sensors.asked
    assert result.verdict == "ask"


@pytest.mark.parametrize(
    "planner",
    [crash, lambda given: "secret-value", lambda given: widened()],
    ids=["crash", "wrong type", "wrong label"],
)
def test_a_check_that_breaks_is_failed_and_the_others_run(
    planner: Callable[[CheckInput], CheckPlan], caplog: pytest.LogCaptureFixture
) -> None:
    broken = Check(name="broken", question="?", planner=planner)
    pattern = rule("test_run", needs=("broken",))

    result = run(broken, check(query()), harmless=(pattern,))

    assert [item.status for item in result.results] == [CheckStatus.FAILED, CheckStatus.FOUND]
    assert result.results[0].problem is not None
    assert (result.verdict, result.missing) == ("ask", ("The check broken failed",))
    assert "secret-value" not in caplog.text + str(result)


def widened() -> CheckPlan:
    return CheckPlan(searches=(query(access_labels=LABELS | {"hr"}),))


def test_a_stop_is_passed_on() -> None:
    with pytest.raises(asyncio.CancelledError):
        run(retriever=Sensors(answers={FIRST: asyncio.CancelledError()}))


# Up to when a result is known


def test_a_result_is_known_up_to_its_end_or_the_newest_record() -> None:
    elsewhere = reading("other", occurred_at=NOW - minutes(1), room="attic")
    here = reading("here", occurred_at=NOW - minutes(30))
    early, late = NOW - minutes(90), NOW
    result = run(
        check(
            query(occurred_before=early),
            query(occurred_before=late),
            query(room=None),
            RecordCount(query=query()),
            query(room="attic"),
        ),
        retriever=Sensors((START, here, elsewhere)),
    ).results[0]

    assert [item.known_until for item in result.searches] == [
        early,
        here.occurred_at,
        # It covers this place too, so it is known no further than this place is.
        here.occurred_at,
        here.occurred_at,
        # Another place than that of the record has no age of its own.
        elsewhere.occurred_at,
    ]
    assert result.known_until == early


@pytest.mark.parametrize(("gap", "verdict"), [(59, "normal"), (60, "ask")])
@pytest.mark.parametrize("quiet_since", [0, 200])
def test_harmless_allows_a_gap_of_less_than_an_hour(
    gap: int, verdict: str, quiet_since: int
) -> None:
    end = NOW - minutes(quiet_since)
    newest = reading("newest", occurred_at=end - minutes(gap))
    start = reading(occurred_at=end - minutes(70))

    result = run(
        check(query(occurred_before=end)), record=start, retriever=Sensors((start, newest))
    )

    assert result.verdict == verdict
    if verdict == "ask":
        assert "not known up to the end" in result.missing[0]
        assert "newer" in result.missing[0]


@pytest.mark.parametrize(("end", "verdict"), [(NOW, "normal"), (NOW + minutes(1), "ask")])
def test_harmless_waits_until_the_time_range_is_over(end: datetime, verdict: str) -> None:
    result = run(check(query(occurred_before=end)))

    assert result.verdict == verdict
    if verdict == "ask":
        assert "not over yet" in result.missing[0]


# The verdict


def test_harmful_needs_one_rule_and_shows_every_one_that_is_met() -> None:
    hot, wet = rule("too_hot"), rule("too_wet")

    result = run(harmful=(hot, rule("other", never), wet))

    assert result.verdict == "fault"
    assert [item.rule for item in result.proofs] == ["too_hot", "too_wet"]


def test_harmless_shows_its_pattern() -> None:
    result = run()

    assert (result.verdict, result.missing) == ("normal", ())
    assert result.proofs[0].proof.citations == (cite(START),)


def test_harmful_can_be_proved_while_a_check_failed() -> None:
    broken = Check(name="broken", question="?", planner=crash)

    assert run(broken, check(query()), harmful=(rule("too_hot"),)).verdict == "fault"


@pytest.mark.parametrize(
    "answer",
    [results(RECENT, has_more=True), results(RECENT, unreadable=1)],
    ids=["cut list", "some unreadable"],
)
def test_an_incomplete_check_supports_harmful_and_not_harmless(answer: object) -> None:
    retriever = Sensors(answers={FIRST: answer})

    undecided = run(retriever=retriever)

    assert undecided.results[0].status is CheckStatus.FOUND
    assert undecided.results[0].incomplete
    assert (undecided.verdict, undecided.missing) == ("ask", ("The check nearby is incomplete",))
    assert run(retriever=retriever, harmful=(rule("too_hot"),)).verdict == "fault"
    # A proof cannot rest on the check itself, because something may be missing from it.
    resting = rule("too_hot", checks=("nearby",))
    assert run(retriever=retriever, harmful=(resting,)).verdict == "ask"


INVENTED = Proof(reason="x", citations=(cite(reading("invented")),))


@pytest.mark.parametrize(
    "wrong",
    [
        rule("wrong", lambda case: INVENTED),
        rule("wrong", checks=("unheard_of",)),
        rule("wrong", checks=("empty",)),
    ],
    ids=["invented record", "unknown check", "check that did not apply"],
)
def test_a_rule_with_a_wrong_citation_leaves_the_verdict_to_a_person(wrong: Rule) -> None:
    checks = (check(query()), check(name="empty"))

    harmful = run(*checks, harmful=(wrong, rule("too_hot")))
    harmless = run(*checks, harmless=(wrong, PATTERN))

    assert harmful.verdict == harmless.verdict == "ask"
    assert [item.rule for item in harmful.proofs] == ["too_hot"]
    assert harmless.proofs == ()
    for result in (harmful, harmless):
        assert "The rule wrong cited" in result.missing[0]


@pytest.mark.parametrize("broken", [crash, lambda case: True], ids=["crash", "wrong type"])
@pytest.mark.parametrize("group", ["harmful", "harmless", "blocks"])
def test_a_rule_that_breaks_makes_harmless_impossible(
    broken: Callable[[CaseFile], object], group: str, caplog: pytest.LogCaptureFixture
) -> None:
    groups = {"harmful": (), "harmless": (PATTERN,), "blocks": ()}
    groups[group] = (*groups[group], rule("broken", broken))

    result = run(**groups)

    assert (result.verdict, result.proofs) == ("ask", ())
    assert result.missing == ("The rule broken could not be checked",)
    assert "broken" in caplog.text
    assert "secret-value" not in caplog.text + str(result)


def test_another_rule_can_still_prove_harmful_when_one_breaks() -> None:
    result = run(harmful=(rule("broken", crash), rule("too_hot")))

    assert result.verdict == "fault"
    assert result.missing == ("The rule broken could not be checked",)


def test_a_block_stops_harmless_and_says_why() -> None:
    result = run(blocks=(rule("door_open"), rule("other", never)))

    assert (result.verdict, result.missing) == ("ask", ("door_open fits",))


def test_the_checks_of_a_block_must_be_complete_also_when_it_is_not_met() -> None:
    later = check(query(occurred_before=NOW + minutes(1)), name="later")
    block = rule("door_open", never, needs=("later",))

    result = run(check(query()), later, blocks=(block,))

    assert result.verdict == "ask"
    assert "later is not over yet" in result.missing[0]


def test_a_needed_check_that_did_not_apply_does_not_stop_harmless() -> None:
    assert run(check()).verdict == "normal"


def test_a_check_that_no_pattern_needs_may_be_incomplete() -> None:
    other = check(query(SECOND), name="other")
    retriever = Sensors(answers={SECOND: RetrievalError("x")})

    assert run(check(query()), other, retriever=retriever).verdict == "normal"


def test_one_pattern_with_all_its_checks_is_enough() -> None:
    other = check(query(SECOND), name="other")
    gap = rule("gap", needs=("other",))
    retriever = Sensors(answers={SECOND: RetrievalError("x")})

    result = run(check(query()), other, retriever=retriever, harmless=(gap, PATTERN))

    assert result.verdict == "normal"
    assert [item.rule for item in result.proofs] == ["test_run"]


def test_without_a_rule_or_pattern_a_person_decides() -> None:
    result = run(harmless=(rule("test_run", never),))

    assert (result.verdict, result.proofs) == ("ask", ())
    assert result.missing == ("No rule or harmless pattern fits what was found",)


def test_a_pattern_that_names_a_failed_check_blames_the_check() -> None:
    result = run(
        retriever=Sensors(answers={FIRST: RetrievalError("down")}),
        harmless=(rule("test_run", checks=("nearby",)),),
    )

    assert (result.verdict, result.missing) == ("ask", ("The check nearby failed",))


def test_failed_checks_are_named_also_when_no_pattern_fits() -> None:
    result = run(retriever=Sensors(answers={FIRST: RetrievalError("down")}), harmless=())

    assert result.missing[0] == "The check nearby failed"


def test_the_investigated_record_is_not_something_that_was_found() -> None:
    alone = run(retriever=Sensors((START,))).results[0]
    with_another = run().results[0]

    assert (alone.status, alone.records) == (CheckStatus.NOTHING_FOUND, ())
    assert (with_another.status, with_another.records) == (CheckStatus.FOUND, (RECENT,))


def test_a_source_that_never_answers_holds_up_the_whole_investigation_only_once() -> None:
    class Silent(Sensors):
        async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
            await asyncio.sleep(60)
            raise AssertionError

    checklist_checks = tuple(check(query(), query(SECOND), name=f"check_{n}") for n in range(5))
    started = time.monotonic()
    result = run(
        *checklist_checks, retriever=Silent(), harmless=(), time_limit=timedelta(milliseconds=50)
    )

    assert time.monotonic() - started < 5
    assert {item.status for item in result.results} == {CheckStatus.FAILED}
    assert "again later" in result.results[-1].searches[-1].problem
    assert result.data_age.newest_visible is None


@pytest.mark.parametrize(
    "answer",
    [
        results(reading("hidden", occurred_at=NOW, label="hr")),
        ["not a result"],
    ],
    ids=["another label", "wrong type"],
)
def test_the_newest_time_is_taken_only_from_a_record_the_person_may_see(answer: object) -> None:
    # The search for the newest record is the one with limit 1.
    age = run(retriever=Sensors(answers={1: answer})).data_age

    assert (age.newest_visible, age.newest_in_place) == (None, None)


def test_every_search_says_how_many_it_found() -> None:
    searches = (query(), RecordCount(query=query()), query(SECOND, room="nowhere"))

    result = run(check(*searches)).results[0]

    assert [item.count for item in result.searches] == [1, 2, 0]


@pytest.mark.parametrize(
    ("silent_for", "verdict"), [(59, "normal"), (60, "ask")], ids=["still sending", "silent"]
)
def test_a_silent_place_stops_harmless_although_others_send(silent_for: int, verdict: str) -> None:
    last = reading("last", occurred_at=NOW - minutes(silent_for))
    elsewhere = reading("elsewhere", occurred_at=NOW - minutes(1), room="attic")

    result = run(check(query(room=None)), retriever=Sensors((START, last, elsewhere)))

    assert result.verdict == verdict


def test_a_place_without_a_known_age_stops_every_search_that_covers_it() -> None:
    age = DataAge(checked_at=NOW, newest_visible=NOW, newest_in_place=None)

    everywhere, other = (
        run(check(query(room=None), query(room="attic")), data_age=age).results[0].searches
    )

    assert (everywhere.in_time, everywhere.known_until) == (False, None)
    assert other.in_time


# The conclusion


def test_the_result_carries_the_conclusion_of_the_checklist_and_nothing_else_changes() -> None:
    guide = Guide(name="Too warm", steps="Open a window.", file_name="warm.md")
    given: list[Record] = []

    def conclude(record: Record) -> Conclusion:
        given.append(record)
        return Conclusion(text="One guide fits", guides=(guide,))

    plain, result = run(), run(conclude=conclude)

    assert plain.conclusion is None
    assert result.conclusion == Conclusion(text="One guide fits", guides=(guide,))
    assert result.model_copy(update={"conclusion": None}) == plain
    assert given == [START]


def test_the_conclusion_comes_after_the_checks_and_the_rules() -> None:
    steps: list[str] = []

    def plan(given: CheckInput) -> CheckPlan:
        steps.append("check")
        return CheckPlan(facts=("x",))

    def judge(case: CaseFile) -> None:
        steps.append("rule")

    def conclude(record: Record) -> Conclusion:
        steps.append("conclusion")
        return Conclusion(text="x")

    run(
        Check(name="nearby", question="?", planner=plan),
        harmful=(rule("too_hot", judge),),
        conclude=conclude,
    )

    assert steps == ["check", "rule", "conclusion"]


@pytest.mark.parametrize(
    ("conclude", "reason"),
    [
        (crash, "the conclusion failed: KeyError at test_investigate.py"),
        (lambda record: None, "did not return one"),
        (lambda record: "secret-value", "did not return one"),
    ],
    ids=["crash", "nothing", "a text"],
)
def test_a_conclusion_that_fails_is_a_problem_and_changes_nothing_else(
    conclude: Callable[[Record], Conclusion], reason: str, caplog: pytest.LogCaptureFixture
) -> None:
    result = run(conclude=conclude)

    assert result.conclusion == Conclusion(
        problem="The steps for what to do next could not be shown, because of a fault in the"
        " platform. This does not mean that there are none"
    )
    assert result.model_copy(update={"conclusion": None}) == run()
    (line,) = [item.getMessage() for item in caplog.records if "Conclusion" in item.getMessage()]
    assert reason in line
    assert "instance='lab' record='start'" in line
    assert "secret-value" not in caplog.text + str(result)


def test_a_problem_that_the_checklist_returns_is_shown_and_left_for_the_pack_to_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    problem = Conclusion(problem="The manuals cannot be read")

    assert run(conclude=lambda record: problem).conclusion == problem
    assert "manuals" not in caplog.text
