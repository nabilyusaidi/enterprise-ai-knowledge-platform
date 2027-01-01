from datetime import timedelta

import pytest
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
    run_checks,
    sign_in,
)

from knowledge_platform.core import CheckResult, CheckStatus, Record, RecordCount


def result_of(name: str, record: Record, *others: Record) -> CheckResult:
    results = {result.name: result for result in run_checks(record, others).results}
    return results[name]


def found_by(name: str, record: Record, *others: Record) -> list[Record]:
    return [item for item in result_of(name, record, *others).records if item.ref != record.ref]


def test_every_check_runs_in_its_order() -> None:
    assert [check.name for check in CHECKLIST.checks] == [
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
        "on_source",
        "on_source_attempts",
    ]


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


def test_usual_counts_the_same_rule_on_the_same_machine_before_the_alert() -> None:
    record = command(NOON, MAIL, "tomas", "/usr/bin/id")
    earlier = command(NOON - timedelta(hours=4), MAIL, "tomas", "/usr/bin/id")
    elsewhere = command(NOON - timedelta(hours=3), FILES, "tomas", "/usr/bin/id")
    result = result_of("usual", record, earlier, elsewhere)
    counts = [item.count for item in result.searches if isinstance(item.search, RecordCount)]
    assert counts == [1]
    assert result.records == (elsewhere, earlier)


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
