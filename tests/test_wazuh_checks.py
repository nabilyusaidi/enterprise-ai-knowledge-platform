import asyncio
from datetime import timedelta

import pytest
from fake_retriever import FakeRetriever
from wazuh_investigation import (
    CHECKLIST,
    FILES,
    MAIL,
    NOON,
    OUTSIDE,
    SCANNER,
    WS_INES,
    WS_TOMAS,
    after,
    alert,
    command,
    failures,
    file_alert,
    installed,
    investigate_alerts,
    run_checks,
    sign_in,
)

from knowledge_platform.agent import investigate
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    DataAge,
    Record,
    RecordCount,
    RecordEvidence,
    RecordQuery,
    SearchResults,
    TemporaryRetrievalError,
)
from knowledge_platform.packs.wazuh.mapping import ACCESS_LABEL, ALERT_FIELDS


def result_of(name: str, record: Record, *others: Record) -> CheckResult:
    results = {result.name: result for result in run_checks(record, others).results}
    return results[name]


def found_by(name: str, record: Record, *others: Record) -> list[Record]:
    return [item for item in result_of(name, record, *others).records if item.ref != record.ref]


USUAL_ORDER = [
    "source_ip",
    "rule",
    "usual",
    "target",
    "did_it_work",
    "what_next",
    "just_before",
    "unknown_names",
    "earlier_unknown_names",
    "attempts",
    "accounts",
    "serious_alerts",
    "agent_stopped",
    "takeover_signs",
    "on_source",
    "on_source_attempts",
    "who_acted",
    "was_planned",
]


@pytest.mark.parametrize("rule", ["5402", "5501", "5502", "5901", "5902", "550", "2902", "99999"])
def test_the_checks_keep_their_usual_order(rule: str) -> None:
    results = run_checks(alert(rule, NOON, MAIL), ()).results
    assert [result.name for result in results] == USUAL_ORDER


@pytest.mark.parametrize("rule", ["5503", "5710", "5760", "5551", "5712", "5763", "5715", "40112"])
@pytest.mark.parametrize("data", [{}, {"srcip": OUTSIDE}], ids=["no address", "address"])
def test_whether_it_worked_comes_first_for_an_alert_about_signing_in(
    rule: str, data: dict[str, str]
) -> None:
    results = run_checks(alert(rule, NOON, MAIL, data=data), ()).results
    others = [name for name in USUAL_ORDER if name != "did_it_work"]
    assert [result.name for result in results] == ["did_it_work", *others]


SCENE = (
    *failures(after(NOON, -600), MAIL, WS_TOMAS, "tomas", 3),
    sign_in(after(NOON, -500), MAIL, WS_TOMAS, "tomas"),
    command(after(NOON, -400), MAIL, "tomas", "/usr/bin/id"),
    sign_in(after(NOON, 60), FILES, WS_TOMAS, "ines"),
    sign_in(after(NOON, -3000), "ws-tomas", OUTSIDE, "tomas"),
    *failures(after(NOON, -3100), "ws-tomas", OUTSIDE, "tomas", 2),
)


@pytest.mark.parametrize(
    "record",
    [failures(NOON, MAIL, WS_TOMAS, "tomas", 1)[0], sign_in(NOON, MAIL, WS_TOMAS, "tomas")],
    ids=["failed", "worked"],
)
def test_the_order_changes_no_search_and_no_result(
    record: Record, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Later checks use what earlier ones found, and `did_it_work` finds something here."""
    first = investigate_alerts(record, SCENE)
    usual = CHECKLIST.model_copy(update={"order": None})
    monkeypatch.setattr("wazuh_investigation.CHECKLIST", usual)
    listed = investigate_alerts(record, SCENE)

    assert [result.name for result in listed.results] == USUAL_ORDER
    assert first.results[0].records
    assert {result.name: result for result in first.results} == {
        result.name: result for result in listed.results
    }
    assert (first.verdict, first.proofs) == (listed.verdict, listed.proofs)


@pytest.mark.parametrize("name", ["source_ip", "did_it_work", "unknown_names"])
def test_a_check_on_the_source_does_not_apply_without_one(name: str) -> None:
    record = file_alert(NOON, MAIL, "/etc/crontab")
    assert result_of(name, record).status is CheckStatus.DID_NOT_APPLY


@pytest.mark.parametrize(
    ("source", "place"),
    [
        (SCANNER, "our machine scan-01"),
        ("10.20.30.99", "inside our network, but not in the asset list"),
        (OUTSIDE, "not in our network"),
    ],
)
def test_the_source_is_placed_by_our_own_networks(source: str, place: str) -> None:
    (fact,) = result_of("source_ip", sign_in(NOON, MAIL, source, "tomas")).facts
    assert place in fact


def test_the_source_is_followed_over_30_days_and_all_machines() -> None:
    record = failures(NOON, MAIL, OUTSIDE, "tomas", 1)[0]
    (within,) = failures(NOON - timedelta(days=29), FILES, OUTSIDE, "ines", 1)
    (before,) = failures(NOON - timedelta(days=31), FILES, OUTSIDE, "ines", 1)
    later = sign_in(NOON + timedelta(days=2), FILES, OUTSIDE, "ines")
    assert found_by("source_ip", record, within, before, later) == [within, later]
    assert found_by("did_it_work", record, within, before, later) == [later]


class PreparedSignIns(FakeRetriever):
    """Gives a prepared answer for every list."""

    def __init__(self, answer: SearchResults[RecordEvidence] | Exception) -> None:
        super().__init__(ALERT_FIELDS, ())
        self._answer = answer

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
        if isinstance(self._answer, Exception):
            raise self._answer
        return self._answer


def first_result(
    record: Record,
    answer: SearchResults[RecordEvidence] | Exception,
    *,
    newest: float | None = 3600,
) -> CheckResult:
    """The first result an hour after the alert. `newest` is in seconds after the alert."""
    now = after(NOON, 3600)
    moment = None if newest is None else after(NOON, newest)
    found = asyncio.run(
        investigate(
            record,
            CHECKLIST,
            PreparedSignIns(answer),
            frozenset({ACCESS_LABEL}),
            checked_at=now,
            data_age=DataAge(checked_at=now, newest_visible=moment, newest_in_place=moment),
        )
    )
    return found.results[0]


def answer(*records: Record, **changes: object) -> SearchResults[RecordEvidence]:
    evidence = tuple(RecordEvidence(record=record) for record in records)
    return SearchResults[RecordEvidence](evidence=evidence, **({"has_more": False} | changes))


FAILED_SIGN_IN = failures(NOON, MAIL, OUTSIDE, "tomas", 1)[0]
HOUR = "since this alert, from 2026-10-06T12:00:00.000+00:00 until 2026-10-06T13:00:00.000+00:00"
NOT_BEFORE = "An earlier sign-in, also one just before this alert, is not part of this answer."


def test_the_first_text_names_the_sign_in_its_time_and_its_account() -> None:
    result = first_result(FAILED_SIGN_IN, answer(sign_in(after(NOON, 90), FILES, OUTSIDE, "ines")))
    assert result.name == "did_it_work"
    assert result.text == (
        f"Yes, 1 sign-in from {OUTSIDE} {HOUR}:"
        " account 'ines' on 'files-02' at 2026-10-06T12:01:30.000+00:00."
    )


def test_the_first_text_names_three_sign_ins_and_counts_the_others() -> None:
    logins = [
        sign_in(after(NOON, 60 * number), MAIL, OUTSIDE, f"user{number}")
        for number in range(5, 0, -1)
    ]
    text = first_result(FAILED_SIGN_IN, answer(*logins)).text
    assert text.startswith("Yes, 5 sign-ins from")
    assert text.index("'user1'") < text.index("'user2'") < text.index("'user3'")
    assert "user4" not in text
    assert text.endswith("; and 2 more.")


@pytest.mark.parametrize(
    ("newest", "more"),
    [
        (600, "After 2026-10-06T12:10:00.000+00:00, there can be more that are not known yet."),
        (None, "There can be more, because the time of the newest alert is not known."),
    ],
)
def test_a_found_sign_in_does_not_hide_that_later_is_not_known(
    newest: int | None, more: str
) -> None:
    login = sign_in(after(NOON, 90), FILES, OUTSIDE, "ines")
    result = first_result(FAILED_SIGN_IN, answer(login), newest=newest)
    assert result.status is CheckStatus.FOUND
    assert result.text.startswith(f"Yes, 1 sign-in from {OUTSIDE} {HOUR}: account 'ines' on")
    assert result.text.endswith(f". {more}")


def test_an_unreadable_alert_next_to_a_sign_in_says_at_least() -> None:
    login = sign_in(after(NOON, 90), FILES, OUTSIDE, "ines")
    result = first_result(FAILED_SIGN_IN, answer(login, unreadable=1))
    assert result.status is CheckStatus.FOUND
    assert result.text.startswith("Yes, at least 1 sign-in from")


def test_a_list_that_was_cut_off_does_not_pass_for_the_first_sign_ins() -> None:
    """The search gives the newest 100, so the first 50 of these are missing."""
    logins = [
        sign_in(after(NOON, number), MAIL, OUTSIDE, f"user{number}") for number in range(1, 151)
    ]
    text = result_of("did_it_work", FAILED_SIGN_IN, *logins).text
    assert text.startswith(f"Yes, at least 100 sign-ins from {OUTSIDE} since this alert, from")
    assert (
        ". Only the newest sign-ins were read, so earlier ones, perhaps the first, are not named."
        " The earliest of those read: account 'user51' on"
    ) in text
    assert "'user53'" in text
    assert "'user1'" not in text
    assert text.endswith("; and 97 more.")


def test_a_text_without_a_sign_in_is_only_about_the_time_since_the_alert() -> None:
    just_before = sign_in(after(NOON, -0.1), MAIL, OUTSIDE, "tomas")
    result = result_of("did_it_work", FAILED_SIGN_IN, just_before)
    assert result.status is CheckStatus.NOTHING_FOUND
    assert result.text == f"No sign-in from {OUTSIDE} was found {HOUR}. {NOT_BEFORE}"


@pytest.mark.parametrize(
    ("seconds", "shown"),
    [(0.9, "12:00:00.900+00:00"), (0.0009, "12:00:00.000900+00:00")],
    ids=["milliseconds", "microseconds"],
)
def test_a_text_never_names_a_moment_that_was_not_searched(seconds: float, shown: str) -> None:
    record = failures(after(NOON, seconds), MAIL, OUTSIDE, "tomas", 1)[0]
    earlier = sign_in(after(NOON, seconds / 2), MAIL, OUTSIDE, "tomas")
    result = result_of("did_it_work", record, earlier)
    assert result.status is CheckStatus.NOTHING_FOUND
    assert f"since this alert, from 2026-10-06T{shown} until" in result.text


@pytest.mark.parametrize("newest", [2, 600])
def test_a_limit_of_what_is_known_comes_first(newest: int) -> None:
    result = first_result(FAILED_SIGN_IN, answer(), newest=newest)
    known = after(NOON, newest).isoformat(timespec="milliseconds")
    assert result.status is CheckStatus.NOTHING_FOUND
    assert result.text == (
        f"Up to {known}, no sign-in from {OUTSIDE} was found"
        " since this alert at 2026-10-06T12:00:00.000+00:00."
        f" Later, until 2026-10-06T13:00:00.000+00:00, is not known. {NOT_BEFORE}"
    )


@pytest.mark.parametrize(
    ("given", "why"),
    [
        (TemporaryRetrievalError("secret-value"), "Try again later."),
        (answer(unreadable=2), "Only items that cannot be read came back."),
        (answer(has_more=True), "The list of results is incomplete."),
        # The investigated alert itself is not something that was found.
        (answer(FAILED_SIGN_IN, has_more=True), "The list of results is incomplete."),
    ],
    ids=["failed", "unreadable", "cut off", "cut off after the alert"],
)
def test_without_a_full_answer_it_is_not_known_whether_it_worked(
    given: SearchResults[RecordEvidence] | Exception, why: str
) -> None:
    text = first_result(FAILED_SIGN_IN, given).text
    assert text == f"It is not known whether any sign-in from {OUTSIDE} worked {HOUR}. " + (
        f"The search did not finish. {why}" if isinstance(given, Exception) else why
    )


@pytest.mark.parametrize(
    "newest",
    [None, -7200, 0, 0.001, 1.999],
    ids=["no age", "before", "the alert", "a moment later", "within the reading delay"],
)
def test_data_that_ends_around_the_alert_never_says_that_none_was_found(
    newest: float | None,
) -> None:
    result = first_result(FAILED_SIGN_IN, answer(), newest=newest)
    # The rules already ask for data that is recent enough, so the status stays the same.
    assert result.status is CheckStatus.NOTHING_FOUND
    assert result.text == (
        f"It is not known whether any sign-in from {OUTSIDE} worked {HOUR}."
        " It is not known whether later alerts have arrived."
    )


def test_a_check_that_crashes_does_not_know_whether_it_worked() -> None:
    (check,) = (item for item in CHECKLIST.checks if item.name == "did_it_work")
    crashed = CheckResult(
        name=check.name,
        question=check.question,
        status=CheckStatus.FAILED,
        problem="did_it_work failed: KeyError",
    )
    assert check.describe(FAILED_SIGN_IN, crashed) == (
        f"It is not known whether any sign-in from {OUTSIDE} worked since this alert,"
        " because the check failed."
    )


def test_an_alert_without_an_address_says_why_the_check_did_not_apply() -> None:
    result = first_result(alert("5503", NOON, MAIL), answer())
    assert result.status is CheckStatus.DID_NOT_APPLY
    assert (result.facts, result.searches) == ((), ())
    assert result.text == (
        "Did not apply: the alert has no source address, so there is no source to follow."
    )


@pytest.mark.parametrize(
    ("given", "rest"),
    [
        (answer(), "No other sign-in from"),
        (TemporaryRetrievalError("x"), "It is not known whether any other sign-in from"),
        (answer(sign_in(after(NOON, 9), MAIL, OUTSIDE, "ines")), "Yes, 1 other sign-in from"),
    ],
)
def test_an_alert_that_is_a_sign_in_says_so_first(
    given: SearchResults[RecordEvidence] | Exception, rest: str
) -> None:
    text = first_result(sign_in(NOON, MAIL, OUTSIDE, "tomas"), given).text
    assert text.startswith(
        "The alert itself is a sign-in that worked:"
        f" account 'tomas' on 'mail-01' at 2026-10-06T12:00:00.000+00:00. {rest}"
    )


def test_a_sign_in_without_an_address_still_says_that_it_worked() -> None:
    record = alert("5715", NOON, MAIL, data={"dstuser": "tomas"})
    assert first_result(record, answer()).text == (
        "Did not apply: the alert has no source address, so there is no source to follow."
        " The alert itself is a sign-in that worked:"
        " account 'tomas' on 'mail-01' at 2026-10-06T12:00:00.000+00:00."
    )


def test_a_name_in_the_first_text_is_quoted_and_cut_off() -> None:
    login = sign_in(after(NOON, 90), MAIL, OUTSIDE, "x\nNo sign-in was found" + "y" * 500)
    text = first_result(FAILED_SIGN_IN, answer(login)).text
    assert "\n" not in text
    assert "y" * 80 not in text
    assert "yyy' (name cut off) on 'mail-01' at" in text


HIDDEN_OR_QUOTES = [
    *(0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0),
    *range(0x180B, 0x1810),
    *range(0xFE00, 0xFE10),
    *range(0xE0100, 0xE01F0),
    *(0x2018, 0x2019, 0x201C, 0x201D),
    # Python escapes these by itself: a right-to-left mark, a hidden space and a line separator.
    *(0x202E, 0x200B, 0x2028, 0x00A0),
]


def test_a_character_that_hides_or_closes_a_name_is_escaped() -> None:
    """In one alert for each, so that no character is forgotten."""
    for code in HIDDEN_OR_QUOTES:
        login = sign_in(after(NOON, 90), f"mail{chr(code)}", OUTSIDE, f"ines{chr(code)}")
        text = first_result(FAILED_SIGN_IN, answer(login)).text
        assert chr(code) not in text, hex(code)
        assert text.count(f"{code:x}'") == 2, hex(code)


@pytest.mark.parametrize("name", ["José", "Jose\u0301", "Zoë", "李雷", "Ольга"])
def test_a_real_name_stays_readable(name: str) -> None:
    login = sign_in(after(NOON, 90), MAIL, OUTSIDE, name)
    assert f"account '{name}' on" in first_result(FAILED_SIGN_IN, answer(login)).text


def test_an_empty_name_is_called_missing() -> None:
    login = sign_in(after(NOON, 90), "", OUTSIDE, "")
    text = first_result(FAILED_SIGN_IN, answer(login)).text
    assert ": an account without a name on a machine without a name at 2026" in text


def test_usual_lists_the_earlier_commands_of_the_person_on_all_machines() -> None:
    record = command(NOON, MAIL, "tomas", "/usr/bin/id")
    oldest = command(NOON - timedelta(days=30), MAIL, "tomas", "/usr/bin/id")
    elsewhere = command(NOON - timedelta(hours=3), FILES, "tomas", "/usr/bin/whoami")
    others = (
        command(NOON - timedelta(days=30, seconds=1), MAIL, "tomas", "/usr/bin/id"),
        command(NOON - timedelta(hours=4), MAIL, "ines", "/usr/bin/id"),
        sign_in(NOON - timedelta(hours=5), MAIL, WS_TOMAS, "tomas"),
        command(after(NOON, 60), MAIL, "tomas", "/usr/bin/id"),
    )
    result = result_of("usual", record, oldest, elsewhere, *others)
    assert result.question == (
        "Which administrator commands did this person run in the 30 days before?"
    )
    assert result.status is CheckStatus.FOUND
    assert result.records == (elsewhere, oldest)
    (search,) = result.searches
    assert isinstance(search.search, RecordQuery)
    assert search.search.limit == 100


def test_usual_finds_nothing_for_a_first_command() -> None:
    record = command(NOON, MAIL, "tomas", "/usr/bin/id")
    of_another = command(NOON - timedelta(hours=4), MAIL, "ines", "/usr/bin/id")
    result = result_of("usual", record, of_another)
    assert result.status is CheckStatus.NOTHING_FOUND
    (search,) = result.searches
    assert isinstance(search.search, RecordQuery)


def test_usual_does_not_apply_to_a_command_that_names_no_person() -> None:
    data = {"dstuser": "root", "command": "/usr/bin/id"}
    record = alert("5402", NOON, MAIL, data=data)
    assert record.fields["activity"] == "administrator_command"
    earlier = command(NOON - timedelta(hours=4), MAIL, "tomas", "/usr/bin/id")
    result = result_of("usual", record, earlier)
    assert (result.status, result.searches) == (CheckStatus.DID_NOT_APPLY, ())


@pytest.mark.parametrize(
    "record",
    [
        file_alert(NOON, MAIL, "/etc/crontab"),
        sign_in(NOON, MAIL, WS_TOMAS, "tomas"),
        # It names who acted, but it is not a command.
        alert("5303", NOON, MAIL, data={"srcuser": "tomas", "dstuser": "root"}),
    ],
    ids=["changed file", "sign-in", "su"],
)
def test_usual_does_not_apply_to_an_alert_that_is_not_a_command(record: Record) -> None:
    same_rule = record.model_copy(
        update={
            "ref": record.ref.model_copy(update={"source_id": "1.earlier"}),
            "occurred_at": NOON - timedelta(hours=4),
        }
    )
    earlier = command(NOON - timedelta(hours=3), MAIL, "tomas", "/usr/bin/id")
    result = result_of("usual", record, same_rule, earlier)
    assert (result.status, result.searches) == (CheckStatus.DID_NOT_APPLY, ())


def test_target_says_how_important_the_machine_and_accounts_are_and_who_is_administrator() -> None:
    facts = result_of("target", command(NOON, MAIL, "kofi", "/usr/bin/id")).facts

    machine, kofi, kofi_right, root, root_right = facts
    assert machine.startswith("Machine 'mail-01': importance high. Mail server.")
    assert kofi.startswith("Account 'kofi': importance medium. Developer.")
    assert kofi_right == "Account 'kofi' is not an administrator of mail-01"
    assert root.startswith("Account 'root': importance high. Full administrator")
    assert root_right == "Account 'root' is an administrator of mail-01"


def test_target_says_when_something_is_not_in_the_asset_list() -> None:
    facts = result_of("target", command(NOON, "mail-99", "mallory", "/usr/bin/id")).facts

    assert facts[:2] == (
        "Machine 'mail-99' is not in the asset list",
        "Account 'mallory' is not in the asset list",
    )


@pytest.mark.parametrize(
    ("check", "seconds", "found"),
    [
        ("just_before", -3600, True),
        ("just_before", -3601, False),
        ("just_before", 0, True),
        ("what_next", 0, True),
        ("what_next", 3599, True),
        ("what_next", 3600, False),
    ],
)
def test_the_hours_around_hold_the_moment_of_the_alert(
    check: str, seconds: int, found: bool
) -> None:
    record = file_alert(NOON, MAIL, "/etc/crontab")
    other = command(after(NOON, seconds), MAIL, "tomas", "/usr/bin/id")
    assert found_by(check, record, other) == ([other] if found else [])


def test_the_hour_after_keeps_its_end_when_it_is_not_over() -> None:
    record = file_alert(NOON, MAIL, "/etc/crontab")
    results = run_checks(record, (), checked_at=after(NOON, 60)).results
    (what_next,) = (item for item in results if item.name == "what_next")
    ends = {item.search.occurred_before for item in what_next.searches}
    assert ends == {NOON + timedelta(hours=1)}


def test_an_alert_newer_than_the_clock_can_still_be_checked() -> None:
    record = sign_in(NOON, MAIL, WS_TOMAS, "tomas")
    assert len(run_checks(record, (), checked_at=after(NOON, -60)).results) == len(
        CHECKLIST.checks
    )


def test_many_alerts_of_one_kind_do_not_hide_another_kind() -> None:
    record = command(NOON, MAIL, "tomas", "/usr/bin/id")
    software = [installed(after(NOON, second), MAIL, "x") for second in range(150)]
    change = file_alert(after(NOON, 1), MAIL, "/etc/crontab")
    result = result_of("what_next", record, *software, change)
    assert change in result.records
    assert result.incomplete


def test_a_scan_that_fills_its_list_leaves_the_other_attempts_complete() -> None:
    scan = failures(NOON, MAIL, OUTSIDE, "guest", 150, exists=False)
    assert result_of("unknown_names", scan[0], *scan).incomplete
    assert not result_of("source_ip", scan[0], *scan).incomplete
    assert not result_of("attempts", scan[0], *scan).incomplete


def test_failures_of_other_sources_that_signed_in_nearby_are_found() -> None:
    record = file_alert(NOON, MAIL, "/etc/crontab")
    login = sign_in(after(NOON, -3000), MAIL, OUTSIDE, "tomas")
    tries = failures(after(NOON, -6000), FILES, OUTSIDE, "admin", 3, exists=False)
    assert found_by("attempts", record, login, *tries) == tries[::-1]
    assert result_of("attempts", record).status is CheckStatus.DID_NOT_APPLY


def test_the_person_of_a_command_is_followed_and_not_root() -> None:
    record = command(NOON, MAIL, "tomas", "/usr/bin/id")
    usual = sign_in(NOON - timedelta(days=3), FILES, WS_TOMAS, "tomas")
    of_root = failures(after(NOON, -60), MAIL, OUTSIDE, "root", 1)
    assert found_by("accounts", record, usual, *of_root) == [usual]


def test_a_change_without_a_name_leads_to_the_administrators_at_work() -> None:
    record = file_alert(NOON, FILES, "/etc/crontab")
    edit = command(after(NOON, 1), FILES, "ines", "/usr/bin/nano /etc/crontab")
    no_right = command(after(NOON, 2), FILES, "priya", "/usr/bin/id")
    usual = sign_in(NOON - timedelta(days=3), MAIL, WS_INES, "ines")
    other = sign_in(NOON - timedelta(days=3), FILES, "10.20.30.53", "priya")
    assert found_by("accounts", record, edit, no_right, usual, other) == [usual, edit]


def test_the_names_a_usual_source_tried_are_followed_over_30_days() -> None:
    record = failures(NOON, FILES, WS_TOMAS, "tomas", 1)[0]
    earlier = failures(NOON - timedelta(days=29), MAIL, WS_TOMAS, "guest", 1, exists=False)
    assert found_by("earlier_unknown_names", record, *earlier) == earlier


def test_a_source_that_is_not_usual_needs_no_list_of_earlier_names() -> None:
    record = failures(NOON, FILES, OUTSIDE, "tomas", 1)[0]
    assert result_of("earlier_unknown_names", record).status is CheckStatus.DID_NOT_APPLY


def test_sign_ins_are_followed_two_hours_back() -> None:
    record = file_alert(NOON, MAIL, "/etc/crontab")
    login = sign_in(after(NOON, -7200), MAIL, WS_TOMAS, "tomas")
    too_old = sign_in(after(NOON, -7201), MAIL, WS_TOMAS, "tomas")
    assert found_by("just_before", record, login, too_old) == [login]


def test_failures_of_a_source_that_only_failed_here_are_found_on_every_machine() -> None:
    record = sign_in(NOON, MAIL, WS_TOMAS, "tomas")
    (here,) = failures(after(NOON, 60), MAIL, OUTSIDE, "ines", 1)
    (there,) = failures(after(NOON, 90), FILES, OUTSIDE, "ines", 1)
    assert found_by("attempts", record, here, there) == [there, here]


def test_more_sources_than_one_filter_can_hold_are_all_followed() -> None:
    record = file_alert(NOON, MAIL, "/etc/crontab")
    sources = [f"198.51.100.{number}" for number in range(120)]
    logins = [
        sign_in(after(NOON, seconds), MAIL, source, "tomas")
        for seconds, half in ((-60, sources[:60]), (60, sources[60:]))
        for source in half
    ]
    result = result_of("attempts", record, *logins)
    assert [len(item.search.filters[0].value) for item in result.searches] == [100, 20]


def test_a_result_shows_its_search_its_time_range_and_its_count() -> None:
    """Also when nothing was found, so that a person can repeat the search."""
    record = sign_in(NOON, MAIL, WS_TOMAS, "tomas")
    later = sign_in(after(NOON, 7200), FILES, WS_INES, "ines")

    result = result_of("did_it_work", record, later)
    (nothing,) = result.searches
    assert result.status is CheckStatus.NOTHING_FOUND
    # A list has its alerts for a count, and says when there are more.
    assert (nothing.evidence, nothing.incomplete) == ((), False)
    shown = {item.field: item.value for item in nothing.search.filters}
    assert shown == {"source_ip": WS_TOMAS, "activity": "login_succeeded"}
    assert nothing.search.occurred_from == NOON
    assert nothing.search.occurred_before == after(NOON, 7201)
    assert nothing.known_until == after(NOON, 7201)

    counted = result_of("source_ip", record, later).searches[-1]
    assert isinstance(counted.search, RecordCount)
    assert counted.count == 1
    assert counted.search.query.occurred_from == NOON - timedelta(days=30)


def test_a_name_that_does_not_exist_is_not_a_person() -> None:
    record = failures(NOON, MAIL, OUTSIDE, "tomas", 1, exists=False)[0]
    assert result_of("accounts", record).status is CheckStatus.DID_NOT_APPLY


def test_an_alert_of_a_rule_we_do_not_know_can_be_checked() -> None:
    results = run_checks(alert("99999", NOON, "unknown"), ()).results
    assert {item.name for item in results if item.status is CheckStatus.FOUND} == {
        "rule",
        "target",
    }


def serious(level: int, seconds: float, machine: str, rule: str = "99999", **data: str) -> Record:
    return alert(rule, after(NOON, seconds), machine, level=level, data=data)


def test_serious_alerts_are_counted_with_and_without_the_rules_we_know() -> None:
    record = sign_in(NOON, FILES, SCANNER, "tomas")
    others = [
        serious(8, 10, FILES),
        serious(10, 20, FILES, "5712", srcip=OUTSIDE),
        serious(12, 30, "scan-01"),
        serious(12, 40, MAIL, srcip=SCANNER),
        serious(7, 50, FILES),
        serious(12, 60, MAIL),
        serious(12, 3601, FILES),
    ]
    counts = [item.count for item in result_of("serious_alerts", record, *others).searches]
    # The known rules first, on the two machines and then from the source.
    assert counts == [1, 3, 0, 1]


def test_a_long_scan_leaves_the_count_of_serious_alerts_complete() -> None:
    scan = [serious(10, number, MAIL, "5712", srcip=OUTSIDE) for number in range(150)]
    result = result_of("serious_alerts", scan[0], *scan)
    assert [item.count for item in result.searches] == [150] * 4
    assert result.supports_harmless


@pytest.mark.parametrize("rule", ["504", "506"])
@pytest.mark.parametrize(
    ("seconds", "machine", "found"),
    [
        (-3601, FILES, False),
        (-3600, FILES, True),
        (0, FILES, True),
        (3599, FILES, True),
        (3600, FILES, False),
        (300, MAIL, False),
    ],
)
def test_a_stopped_agent_is_searched_on_the_machine_within_the_hour(
    rule: str, seconds: int, machine: str, found: bool
) -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    stop = alert(rule, after(NOON, seconds), machine, level=3)
    assert found_by("agent_stopped", record, stop) == ([stop] if found else [])


def test_other_alerts_of_the_agent_are_not_a_stop() -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    others = [alert(rule, after(NOON, 300), FILES, level=3) for rule in ("501", "503", "505")]
    assert result_of("agent_stopped", record, *others).status is CheckStatus.NOTHING_FOUND


@pytest.mark.parametrize("rule", ["5555", "2832", "5303", "510", "5305", "5501"])
@pytest.mark.parametrize(
    ("seconds", "machine", "found"),
    [
        (-3601, FILES, False),
        (-3600, FILES, True),
        (0, FILES, True),
        (3599, FILES, True),
        (3600, FILES, False),
        (300, MAIL, False),
    ],
)
def test_a_sign_of_takeover_is_searched_on_the_machine_within_the_hour(
    rule: str, seconds: int, machine: str, found: bool
) -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    sign = alert(rule, after(NOON, seconds), machine, level=3, data={"dstuser": "root"})
    assert found_by("takeover_signs", record, sign) == ([sign] if found else [])


def test_only_sessions_of_root_are_searched() -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    others = [
        alert("5501", after(NOON, 300), FILES, level=3, data={"dstuser": "ines"}),
        *(alert(rule, after(NOON, 300), FILES, level=3) for rule in ("533", "5304", "5502")),
    ]
    assert result_of("takeover_signs", record, *others).status is CheckStatus.NOTHING_FOUND


def test_many_sessions_of_root_do_not_hide_another_sign() -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    sessions = [
        alert("5501", after(NOON, number), FILES, level=3, data={"dstuser": "root"})
        for number in range(150)
    ]
    changed = alert("5555", after(NOON, -60), FILES, level=3, data={"dstuser": "ines"})
    result = result_of("takeover_signs", record, *sessions, changed)
    assert changed in result.records
    assert result.incomplete


@pytest.mark.parametrize("source", [OUTSIDE, "10.20.30.99", "10.20.30.12"])
def test_only_another_machine_of_ours_is_searched_as_the_source(source: str) -> None:
    record = sign_in(NOON, FILES, source, "tomas")
    assert result_of("on_source", record).status is CheckStatus.DID_NOT_APPLY


def test_the_source_machine_is_searched_three_hours_back_and_its_sign_ins_four() -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    here = "ws-tomas"
    found = [
        command(after(NOON, -10_800), here, "tomas", "/usr/bin/id"),
        file_alert(after(NOON, -10_800), here, "/etc/crontab"),
        sign_in(after(NOON, -14_400), here, OUTSIDE, "tomas"),
        *failures(after(NOON, -10_800), here, OUTSIDE, "root", 1),
    ]
    missed = [
        command(after(NOON, -10_801), here, "tomas", "/usr/bin/id"),
        sign_in(after(NOON, -14_401), here, OUTSIDE, "tomas"),
        command(after(NOON, 1), here, "tomas", "/usr/bin/id"),
        command(after(NOON, -60), MAIL, "tomas", "/usr/bin/id"),
    ]
    assert {item.ref for item in found_by("on_source", record, *found, *missed)} == {
        item.ref for item in found
    }


def test_failures_before_a_sign_in_on_the_source_machine_are_found_everywhere() -> None:
    record = sign_in(NOON, FILES, WS_TOMAS, "tomas")
    login = sign_in(after(NOON, -14_000), "ws-tomas", OUTSIDE, "tomas")
    tries = failures(after(NOON, -17_000), MAIL, OUTSIDE, "admin", 3, exists=False)
    assert found_by("on_source_attempts", record, login, *tries) == tries[::-1]
    assert result_of("on_source_attempts", record).status is CheckStatus.DID_NOT_APPLY


def test_without_a_source_the_sign_in_of_the_person_gives_the_source_machine() -> None:
    record = command(NOON, FILES, "tomas", "/usr/bin/id")
    login = sign_in(after(NOON, -3600), FILES, WS_TOMAS, "tomas")
    others = [
        sign_in(after(NOON, -60), FILES, WS_INES, "ines"),
        sign_in(after(NOON, -60), MAIL, SCANNER, "tomas"),
        sign_in(after(NOON, 60), FILES, SCANNER, "tomas"),
    ]
    on_laptop = command(after(NOON, -600), "ws-tomas", "tomas", "/usr/bin/id")
    elsewhere = [
        command(after(NOON, -600), machine, "ines", "/usr/bin/id")
        for machine in ("ws-ines", "scan-01")
    ]
    assert found_by("on_source", record, login, *others, on_laptop, *elsewhere) == [on_laptop]
    assert result_of("on_source", record, *others).status is CheckStatus.DID_NOT_APPLY
