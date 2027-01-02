"""Who made a change, and whether it was planned. No verdict may depend on either."""

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fake_retriever import FakeRetriever
from wazuh_indexer import load_script
from wazuh_investigation import (
    FILES,
    MAIL,
    NOON,
    OUTSIDE,
    SURROUNDINGS,
    WS_INES,
    WS_TOMAS,
    after,
    alert,
    command,
    failures,
    file_alert,
    installed,
    investigate_alerts,
    new_account,
    run_checks,
    sign_in,
)
from wazuh_samples import SAMPLES_FOLDER

from knowledge_platform.agent import (
    Claim,
    Explanation,
    investigate,
    remove_unsupported_claims,
)
from knowledge_platform.agent.claims import MAX_CLAIM_TEXT
from knowledge_platform.agent.sentences import write_sentences
from knowledge_platform.core import (
    Checklist,
    CheckResult,
    CheckStatus,
    Investigation,
    Record,
    RecordEvidence,
    RecordQuery,
    SearchResults,
    TemporaryRetrievalError,
)
from knowledge_platform.packs.wazuh import Surroundings, alert_checklist, checks
from knowledge_platform.packs.wazuh.mapping import ACCESS_LABEL, ALERT_FIELDS

WHO, PLANNED = "who_acted", "was_planned"
NEW_CHECKS = {WHO: "_who_acted", PLANNED: "_was_planned"}
SERVICE = "/etc/systemd/system/x.service"
# The daily update of mail-01 is planned from 06:00 to 07:00.
UPDATE_TIME = NOON.replace(hour=6, minute=30)
NOT_CHECKED = "Planned work could not be checked"

score = load_script(Path(__file__).parents[1] / "deploy/wazuh/test-alerts/score.py")
BUILDING = SAMPLES_FOLDER / "test-alerts" / "building"
CASES = {case.name: case for case in score.read_cases(BUILDING)}

CHANGES = {
    "new account": new_account(NOON, MAIL, "backup2"),
    "new service": file_alert(NOON, MAIL, SERVICE, rule="554"),
    "added file": file_alert(NOON, MAIL, "/etc/x", rule="554"),
    "changed file": file_alert(NOON, MAIL, "/etc/crontab"),
    "deleted file": file_alert(NOON, MAIL, "/etc/x", rule="553"),
    "changed software": installed(NOON, MAIL, "mosquitto"),
}
CHANGED = {record.fields["activity"] for record in CHANGES.values()}
every_change = pytest.mark.parametrize("record", CHANGES.values(), ids=CHANGES)


def result_of(name: str, record: Record, *others: Record) -> CheckResult:
    return next(item for item in run_checks(record, others).results if item.name == name)


def text_of(name: str, record: Record, *others: Record) -> str:
    return "\n".join(result_of(name, record, *others).facts)


def naming(record: Record, person: str) -> Record:
    return record.model_copy(update={"fields": record.fields | {"acting_account": person}})


def use_planned(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    planned = tuple(work for work in SURROUNDINGS.planned if work.name in names)
    surroundings = SURROUNDINGS.model_copy(update={"planned": planned})
    monkeypatch.setattr("wazuh_investigation.CHECKLIST", alert_checklist(surroundings))


# Who acted


@every_change
def test_an_alert_that_names_a_person_shows_that_person_and_no_leads(record: Record) -> None:
    of_another = command(after(NOON, -60), MAIL, "ines", "/usr/bin/id")
    text = text_of(WHO, naming(record, "tomas"), of_another)
    assert "names account 'tomas'" in text
    assert "not known" not in text
    assert "ines" not in text


@every_change
def test_without_a_name_commands_and_sign_ins_are_leads_and_not_proof(record: Record) -> None:
    login = sign_in(after(NOON, -120), MAIL, WS_TOMAS, "tomas")
    edit = command(after(NOON, -60), MAIL, "tomas", "/usr/bin/nano /etc/crontab")
    result = result_of(WHO, record, login, edit)

    assert result.status is CheckStatus.FOUND
    unknown, commands, sign_ins, limit = result.facts
    assert unknown == "Who made the change is not known: the alert names nobody"
    assert commands == (
        "Possible leads, not proof. Administrator commands on 'mail-01',"
        " about 11:00 to 12:00 UTC on 6 October 2026: account 'tomas' ran"
        " '/usr/bin/nano /etc/crontab' at 11:59 UTC on 6 October 2026"
    )
    assert sign_ins == (
        "Possible leads, not proof. Sign-ins on 'mail-01',"
        " about 10:00 to 12:00 UTC on 6 October 2026:"
        f" account 'tomas' from {WS_TOMAS} at 11:58 UTC on 6 October 2026"
    )
    # A person does not know the internal names of checks.
    assert not any(check.name in limit for check in checks.alert_checks(SURROUNDINGS))
    assert "there can be more" in limit
    assert {source.ref for source in result.sources} == {login.ref, edit.ref}


def test_an_empty_name_is_not_a_person() -> None:
    record = naming(CHANGES["changed file"], "")
    assert "is not known" in text_of(WHO, record)


def test_two_people_signed_in_at_the_same_time_are_both_shown_and_neither_is_chosen() -> None:
    record = CHANGES["changed file"]
    logins = [
        sign_in(after(NOON, -300), MAIL, WS_TOMAS, "tomas"),
        sign_in(after(NOON, -300), MAIL, WS_INES, "ines"),
    ]
    unknown, _, sign_ins, _ = result_of(WHO, record, *logins).facts
    assert "is not known" in unknown
    assert f"account 'tomas' from {WS_TOMAS}" in sign_ins
    assert f"account 'ines' from {WS_INES}" in sign_ins


def test_one_busy_person_does_not_hide_another() -> None:
    record = CHANGES["changed file"]
    busy = [command(after(NOON, -n), MAIL, "tomas", f"/usr/bin/id {n}") for n in range(1, 9)]
    other = command(after(NOON, -1800), MAIL, "ines", "/usr/bin/whoami")
    same_account = [
        sign_in(after(NOON, -60), MAIL, WS_TOMAS, "tomas"),
        sign_in(after(NOON, -90), MAIL, OUTSIDE, "tomas"),
    ]
    _, commands, sign_ins, _ = result_of(WHO, record, *busy, other, *same_account).facts
    assert "'/usr/bin/id 1'" in commands
    assert "the newest of 8 found" in commands
    assert "'/usr/bin/whoami'" in commands
    # A stolen account shows as a second address.
    assert WS_TOMAS in sign_ins
    assert OUTSIDE in sign_ins


def test_one_account_with_many_addresses_does_not_hide_another_person() -> None:
    logins = [
        *(sign_in(after(NOON, -n), MAIL, f"198.51.100.{n}", "tomas") for n in range(1, 6)),
        sign_in(after(NOON, -1800), MAIL, WS_INES, "ines"),
    ]
    sign_ins = result_of(WHO, CHANGES["changed file"], *logins).facts[2]
    assert f"account 'ines' from {WS_INES}" in sign_ins
    assert "198.51.100.1 " in sign_ins
    assert sign_ins.endswith("; and 3 more")


def test_two_long_names_that_start_the_same_stay_two_people() -> None:
    both = [command(after(NOON, -n), MAIL, "a" * 64 + str(n), f"/usr/bin/id {n}") for n in (1, 2)]
    commands = result_of(WHO, CHANGES["changed file"], *both).facts[1]
    assert "'/usr/bin/id 1'" in commands
    assert "'/usr/bin/id 2'" in commands


def test_two_people_without_an_address_stay_two_people() -> None:
    both = [
        alert("5715", after(NOON, -n), MAIL, data={"dstuser": name})
        for n, name in enumerate(("tomas", "ines"), start=1)
    ]
    sign_ins = result_of(WHO, CHANGES["changed file"], *both).facts[2]
    assert "account 'tomas' from an address that the alert does not show" in sign_ins
    assert "account 'ines' from an address that the alert does not show" in sign_ins


def test_more_people_than_a_text_names_are_counted() -> None:
    record = CHANGES["changed file"]
    logins = [sign_in(after(NOON, -n), MAIL, WS_TOMAS, f"user{n}") for n in range(1, 6)]
    sign_ins = result_of(WHO, record, *logins).facts[2]
    assert "'user3'" in sign_ins
    assert "'user4'" not in sign_ins
    assert sign_ins.endswith("; and 2 more")


@pytest.mark.parametrize(
    ("other", "is_lead"),
    [
        (command(after(NOON, -3600), MAIL, "tomas", "/usr/bin/id"), True),
        (command(after(NOON, -3601), MAIL, "tomas", "/usr/bin/id"), False),
        (command(NOON, MAIL, "tomas", "/usr/bin/id"), True),
        (command(after(NOON, 1), MAIL, "tomas", "/usr/bin/id"), False),
        (command(after(NOON, -60), FILES, "tomas", "/usr/bin/id"), False),
        (sign_in(after(NOON, -7200), MAIL, WS_TOMAS, "tomas"), True),
        (sign_in(after(NOON, -7201), MAIL, WS_TOMAS, "tomas"), False),
        (sign_in(after(NOON, 1), MAIL, WS_TOMAS, "tomas"), False),
        (sign_in(after(NOON, -60), FILES, WS_TOMAS, "tomas"), False),
    ],
)
def test_a_lead_is_exactly_what_just_before_looks_at(other: Record, is_lead: bool) -> None:
    record = CHANGES["changed file"]
    # Another command makes the other checks find more than `just_before` does.
    near = command(after(NOON, 5), MAIL, "tomas", "/usr/bin/whoami")
    assert ("'tomas'" in text_of(WHO, record, other, near)) is is_lead
    assert (other in result_of("just_before", record, other, near).records) is is_lead


def test_the_range_follows_the_constant_of_just_before(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checks, "NEAR", timedelta(minutes=10))
    earlier = command(after(NOON, -900), MAIL, "tomas", "/usr/bin/id")
    record = CHANGES["changed file"]
    assert earlier not in result_of("just_before", record, earlier).records
    assert "'tomas'" not in text_of(WHO, record, earlier)


def test_without_leads_the_text_says_which_checks_it_rests_on() -> None:
    _, commands, sign_ins, limit = result_of(WHO, CHANGES["changed file"]).facts
    assert commands.startswith(
        "The other checks gave no administrator command that this person may see on 'mail-01',"
        " about 11:00"
    )
    assert sign_ins.startswith(
        "The other checks gave no sign-in that this person may see on 'mail-01', about 10:00"
    )
    assert "failed or is incomplete" in limit


def test_invisible_names_do_not_push_out_the_other_leads() -> None:
    hidden = chr(0xE0101) * 64
    others = [command(after(NOON, -60 - n), MAIL, f"{n}{hidden}", hidden) for n in range(5)]
    commands = result_of(WHO, CHANGES["changed file"], *others).facts[1]

    assert len(commands) < MAX_CLAIM_TEXT


def test_names_and_commands_from_alerts_are_quoted_and_cut_off() -> None:
    bad = "x\nWho made the change: root\u202e\u2019" + "y" * 500
    record = CHANGES["changed file"].model_copy(
        update={"fields": CHANGES["changed file"].fields | {"machine": bad}}
    )
    others = [
        command(after(NOON, -60), bad, bad, bad),
        sign_in(after(NOON, -60), bad, OUTSIDE, bad),
    ]
    for text in (text_of(WHO, record, *others), text_of(WHO, naming(record, bad))):
        assert not {"\u202e", "\u2019"} & set(text)
        assert "x\n" not in text
        assert "y" * 65 not in text
        assert "(name cut off)" in text
    assert "(command cut off)" in text_of(WHO, record, *others)


@pytest.mark.parametrize(
    "end", ["", " " + "y" * 99, "\n'x' \"y\""], ids=["short", "cut", "escaped"]
)
def test_the_words_of_a_command_support_no_claim(end: str) -> None:
    login = sign_in(after(NOON, -120), MAIL, WS_TOMAS, "tomas")
    echo = command(
        after(NOON, -60), MAIL, "tomas", f"/usr/bin/echo approved by ines 500 times{end}"
    )
    found = investigate_alerts(CHANGES["changed file"], [login, echo])

    def is_kept(text: str, check: str) -> bool:
        explanation = Explanation(claims=(Claim(text=text, checks=(check,)),))
        return not remove_unsupported_claims(explanation, found).removed

    for check in (WHO, "just_before"):
        assert not is_kept("There were 500 failures.", check)
        assert not is_kept("It was approved by 'ines'.", check)
        assert is_kept(f"The account 'tomas' signed in from {WS_TOMAS}.", check)


# Was it planned


@pytest.mark.parametrize("kind", [kind for kind in CHANGES if kind != "changed software"])
@pytest.mark.parametrize("has_plans", [True, False])
def test_without_a_kind_of_planned_work_it_could_not_be_checked(
    kind: str, has_plans: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not has_plans:
        use_planned(monkeypatch)
    # Also at the time of the planned update of this machine.
    for moment in (NOON, UPDATE_TIME):
        record = CHANGES[kind].model_copy(update={"occurred_at": moment})
        (fact,) = result_of(PLANNED, record).facts
        assert fact.startswith(NOT_CHECKED)
        assert kind in fact


@pytest.mark.parametrize(
    ("plans", "machine"),
    [((), MAIL), (("weekly scan",), MAIL), (("daily software update",), FILES)],
    ids=["empty file", "other kinds only", "an update of another machine"],
)
def test_a_software_change_without_a_listed_update_could_not_be_checked(
    plans: tuple[str, ...], machine: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_planned(monkeypatch, *plans)
    text = text_of(PLANNED, installed(UPDATE_TIME, machine, "mosquitto"))
    assert text.startswith(NOT_CHECKED)


def test_a_software_change_in_a_planned_update_names_it_and_does_not_call_it_harmless() -> None:
    text = text_of(PLANNED, installed(UPDATE_TIME, MAIL, "mosquitto"))
    assert "fits the planned work listed for this machine (daily software update)" in text
    assert "does not show that the change is harmless" in text


def test_a_claim_may_name_the_planned_work(monkeypatch: pytest.MonkeyPatch) -> None:
    planned = tuple(
        work.model_copy(update={"name": "Patch window 2"})
        for work in SURROUNDINGS.planned
        if work.name == "daily software update"
    )
    surroundings = SURROUNDINGS.model_copy(update={"planned": planned})
    monkeypatch.setattr("wazuh_investigation.CHECKLIST", alert_checklist(surroundings))
    found = investigate_alerts(installed(UPDATE_TIME, MAIL, "mosquitto"), ())
    claim = Claim(text="It fits the planned work Patch window 2.", checks=(PLANNED,))
    assert not remove_unsupported_claims(Explanation(claims=(claim,)), found).removed


def test_a_software_change_at_another_time_does_not_fit_and_is_not_called_unplanned() -> None:
    text = text_of(PLANNED, installed(NOON, MAIL, "mosquitto"))
    assert "does not fit the times of the planned work listed for this machine (daily" in text
    assert "can still have been planned" in text


@pytest.mark.parametrize(
    ("rule", "line"),
    [
        ("2902", "2026-10-06 06:30:00 remove mosquitto:amd64 1.0-1 <none>"),
        # Only lines of dpkg can be read, so the text must not say that nothing was installed.
        ("2932", "Oct  6 06:30:00 mail-01 yum[1]: Installed: mosquitto-1.6-1.el7.x86_64"),
    ],
    ids=["removal", "yum"],
)
def test_a_change_that_cannot_be_read_as_an_update_is_not_explained(rule: str, line: str) -> None:
    text = text_of(PLANNED, alert(rule, UPDATE_TIME, MAIL, log=line))
    assert "could not be read from the alert" in text
    assert "fits the planned work" not in text


@every_change
@pytest.mark.parametrize("moment", [NOON, UPDATE_TIME])
def test_the_result_never_says_not_planned(record: Record, moment: datetime) -> None:
    text = text_of(PLANNED, record.model_copy(update={"occurred_at": moment})).lower()
    assert "not planned" not in text
    assert "unplanned" not in text


# Other kinds of alert


@pytest.mark.parametrize("name", NEW_CHECKS)
@pytest.mark.parametrize(
    "record",
    [
        failures(NOON, MAIL, OUTSIDE, "tomas", 1)[0],
        sign_in(NOON, MAIL, WS_TOMAS, "tomas"),
        command(NOON, MAIL, "tomas", "/usr/bin/id"),
        *(alert(rule, NOON, MAIL) for rule in ("5501", "5502", "5901", "99999")),
    ],
    ids=["failure", "sign-in", "command", "opened", "closed", "new group", "unknown rule"],
)
def test_other_kinds_of_alert_say_that_the_check_did_not_apply(name: str, record: Record) -> None:
    result = result_of(name, record)
    assert (result.status, result.facts) == (CheckStatus.DID_NOT_APPLY, ())


# No verdict depends on them


def build(surroundings: Surroundings, *, without: bool = False) -> Checklist:
    """The checklist. `without` leaves the new checks out, as it was before them."""
    if not without:
        return alert_checklist(surroundings)
    every = checks.alert_checks
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            "knowledge_platform.packs.wazuh.checklist.alert_checks",
            lambda given: tuple(item for item in every(given) if item.name not in NEW_CHECKS),
        )
        return alert_checklist(surroundings)


def without_new_checks(found: Investigation) -> Investigation:
    """Everything else: the verdict, its proofs, what is missing, and all other results."""
    others = tuple(item for item in found.results if item.name not in NEW_CHECKS)
    assert len(others) == len(found.results) - len(NEW_CHECKS)
    return found.model_copy(update={"results": others})


def crash(*_: object) -> None:
    raise ValueError("secret-value")


@pytest.mark.parametrize("crashing", [(), (WHO,), (PLANNED,), (WHO, PLANNED)], ids=str)
@pytest.mark.parametrize("name", CASES)
def test_every_building_case_keeps_its_verdict_proofs_and_missing_parts(
    name: str, crashing: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    before = score.investigate_case(CASES[name], build(SURROUNDINGS, without=True))
    for check in crashing:
        monkeypatch.setattr(checks, NEW_CHECKS[check], crash)
    found = score.investigate_case(CASES[name], build(SURROUNDINGS))

    assert without_new_checks(found) == before
    for result in found.results:
        if result.name in crashing and CASES[name].start.fields["activity"] not in CHANGED:
            assert result.status is CheckStatus.DID_NOT_APPLY
        elif result.name in crashing:
            assert "could not be worked out" in result.facts[0]
            assert "secret-value" not in result.facts[0]
            # The verdict does not use it, but a person must see it.
            assert result.problem is not None
            assert result.problem.startswith("ValueError")
            added = {claim.checks: claim.text for claim in write_sentences(found).added}
            assert added[(result.name,)] == (
                f'The check "{result.question}" failed. Its question is not answered.'
            )


class RecordingRetriever(FakeRetriever):
    """Keeps every request. From number `fails_from` on, each one fails."""

    def __init__(self, records: tuple[Record, ...], fails_from: int | None = None) -> None:
        super().__init__(ALERT_FIELDS, records)
        self.requests: list[RecordQuery] = []
        self._fails_from = fails_from

    async def search_records(self, query: RecordQuery) -> SearchResults[RecordEvidence]:
        self._keep(query)
        return await super().search_records(query)

    async def count_records(self, query: RecordQuery) -> int:
        self._keep(query)
        return await super().count_records(query)

    def _keep(self, query: RecordQuery) -> None:
        self.requests.append(query)
        if self._fails_from is not None and len(self.requests) > self._fails_from:
            raise TemporaryRetrievalError("stopped")


def run_case(
    name: str, checklist: Checklist, fails_from: int | None = None
) -> tuple[Investigation, list[RecordQuery]]:
    case = CASES[name]
    retriever = RecordingRetriever(case.records, fails_from)
    age = score.stand_in_age(case)
    found = asyncio.run(
        investigate(
            case.start,
            checklist,
            retriever,
            frozenset({ACCESS_LABEL}),
            checked_at=age.checked_at,
            data_age=age,
        )
    )
    return found, retriever.requests


@pytest.mark.parametrize("fails_from", [None, 0, 5])
@pytest.mark.parametrize("name", CASES)
def test_the_new_checks_send_no_request_to_wazuh(name: str, fails_from: int | None) -> None:
    """So a search of theirs can neither fail nor bring an alert to the verdict rules."""
    before, asked_before = run_case(name, build(SURROUNDINGS, without=True), fails_from)
    found, asked = run_case(name, build(SURROUNDINGS), fails_from)
    assert asked == asked_before
    assert without_new_checks(found) == before


def test_when_just_before_fails_the_text_says_that_there_can_be_more() -> None:
    changed = next(
        name for name, case in CASES.items() if case.start.fields.get("activity") == "file_changed"
    )
    found, _ = run_case(changed, build(SURROUNDINGS), 0)
    results = {item.name: item for item in found.results}
    assert results["just_before"].status is CheckStatus.FAILED
    assert "failed or is incomplete, there can be more people" in results[WHO].facts[-1]


def test_no_rule_needs_or_cites_a_new_check() -> None:
    rules = build(SURROUNDINGS).rules
    assert rules is not None
    for rule in (*rules.harmful, *rules.harmless, *rules.blocks):
        assert not rule.needs & NEW_CHECKS.keys()


@pytest.mark.parametrize("make", [lambda item: item, lambda item: naming(item, "tomas")])
def test_a_planned_change_by_a_known_person_is_not_noise_while_someone_is_at_work(
    make: Callable[[Record], Record],
) -> None:
    """A trusted administrator is signed in, and the change is at the planned time."""
    login = sign_in(after(UPDATE_TIME, -60), MAIL, WS_TOMAS, "tomas")
    record = make(installed(UPDATE_TIME, MAIL, "mosquitto"))
    found = investigate_alerts(record, [login])
    planned = next(item for item in found.results if item.name == PLANNED)
    assert "fits the planned work" in planned.facts[0]
    assert found.verdict == "needs_a_person"


@pytest.mark.parametrize("moment", [NOON, UPDATE_TIME], ids=["another time", "planned time"])
def test_a_software_change_with_nobody_at_work_keeps_its_verdict(
    moment: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The approved pattern `automatic_update` decides here, and not the new checks."""
    record = installed(moment, MAIL, "mosquitto")
    found = investigate_alerts(record, ())
    monkeypatch.setattr("wazuh_investigation.CHECKLIST", build(SURROUNDINGS, without=True))
    assert without_new_checks(found) == investigate_alerts(record, ())
