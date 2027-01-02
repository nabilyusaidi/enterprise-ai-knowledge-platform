"""The searches of the Wazuh checklist: what each check asks about one alert."""

import logging
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from functools import partial
from itertools import batched
from types import MappingProxyType

from knowledge_platform.core import (
    Check,
    CheckInput,
    CheckPlan,
    CheckResult,
    Citation,
    Filter,
    FilterOperator,
    Record,
    RecordCount,
    RecordQuery,
    describe_crash,
    say_range,
    say_time,
)
from knowledge_platform.packs.wazuh.alert_text import ROOT, adds_package
from knowledge_platform.packs.wazuh.mapping import (
    ACTIVITIES,
    ALERT_KIND,
    ALERTS,
    UNKNOWN_ACCOUNT_RULES,
)
from knowledge_platform.packs.wazuh.surroundings import (
    Account,
    Machine,
    PlannedKind,
    Surroundings,
)

logger = logging.getLogger(__name__)

HISTORY = timedelta(days=30)
NEAR = timedelta(minutes=60)
# How long harm on the machine that someone came from still counts.
ON_SOURCE = timedelta(hours=3)
# From this level Wazuh itself finds an alert serious.
SERIOUS_LEVEL = 8
SERIOUS_ALERTS = "serious_alerts"
DID_IT_WORK = "did_it_work"
# Wazuh reads the logs every two seconds, so two alerts of one moment can change places.
READING_DELAY = timedelta(seconds=2)
# The end of a range is not part of it, and Wazuh keeps whole milliseconds.
_MOMENT = timedelta(milliseconds=1)
# The most that the search contract allows: results, and values in one filter.
_LIMIT = 100
_MOST_VALUES = 100
# A text names this many sign-ins or people. The result of the check holds all that were found.
_MOST_NAMED = 3
# Someone else can choose a name in an alert, so a long one is cut off.
_LONGEST_NAME = 64
_LONGEST_QUOTED = 90
# Invisible and blank characters, and curly quotes, that `repr` leaves as they are.
_ESCAPED = {
    code: f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"
    for code in (
        *(0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0),
        *range(0x180B, 0x1810),
        *range(0xFE00, 0xFE10),
        *range(0xE0100, 0xE01F0),
        *(0x2018, 0x2019, 0x201C, 0x201D),
    )
}

# The sign-in alerts of the SSH server. The login system reports the same attempts again as 5503
# and 5551, so those would count twice.
REAL_ACCOUNT_RULES = frozenset({"5760", "5763"})
UNKNOWN_NAME_RULES = UNKNOWN_ACCOUNT_RULES
# The agent lost its connection, or was stopped. Both are only level 3.
AGENT_STOPPED_RULES = frozenset({"504", "506"})
# Signs that someone stays or takes over. Wazuh gives them a level below the serious ones.
TAKEOVER_SIGNS = MappingProxyType(
    {
        "5555": "a password was changed",
        "2832": "the crontab of a user was changed",
        "5303": "someone became root with su",
        "510": "the rootkit check of Wazuh found something",
    }
)
# Many other things raise these too. Only the text says whether `su` opened a session for root.
FIRST_SU_RULE = "5305"
SESSION_OPENED_RULE = "5501"
FAILURE_ACTIVITIES = frozenset({"login_failed", "repeated_login_failures"})
SIGN_IN = "login_succeeded"
# The alerts that are about signing in.
SIGN_IN_ACTIVITIES = FAILURE_ACTIVITIES | {SIGN_IN}
COMMAND = "administrator_command"
NEW_ACCOUNT = "account_created"
SOFTWARE = "software_changed"
NEW_SERVICE = "service_added"
FILE_ACTIVITIES = frozenset({"file_added", "file_changed", "file_deleted", NEW_SERVICE})
# The alerts about a change, which can be normal work. Who did it and why decides.
_CHANGES = MappingProxyType(
    {
        NEW_ACCOUNT: "a new account",
        NEW_SERVICE: "a new service",
        "file_added": "an added file",
        "file_changed": "a changed file",
        "file_deleted": "a deleted file",
        SOFTWARE: "changed software",
    }
)
# One search for each, so that many alerts of one kind never push out another kind.
_KINDS_NEARBY = (
    frozenset({COMMAND}),
    frozenset({NEW_ACCOUNT}),
    FILE_ACTIVITIES,
    frozenset({SOFTWARE}),
)

# The words for a search, in the sentences that a person reads. They name what its filters mean.
_SUCCESSFUL = "Successful SSH sign-ins"
_FAILED = "Failed SSH sign-ins"
_FAILED_KNOWN = "Failed SSH sign-ins with names that exist"
_FAILED_UNKNOWN = "Failed SSH sign-ins with names that do not exist"
_FILES_AND_SERVICES = "Changes of watched files and new services"
_ADDRESSES = "addresses"
_KINDS_NEARBY_IN_WORDS = (
    "Administrator commands",
    "New accounts",
    _FILES_AND_SERVICES,
    "Changes of software",
)


def alert_checks(surroundings: Surroundings) -> tuple[Check, ...]:
    """The checks in their usual order. Later ones use what earlier ones found."""

    def check(
        name: str,
        question: str,
        planner: Callable[[Surroundings, CheckInput], CheckPlan],
        describe: Callable[[Record, CheckResult], str] | None = None,
    ) -> Check:
        return Check(
            name=name,
            question=question,
            planner=partial(planner, surroundings),
            describe=describe,
        )

    return (
        check("source_ip", "Inside or outside our network, and what else did it do?", _source),
        check("rule", "What does the rule mean, and how serious is it?", _rule),
        check(
            "usual",
            "Which administrator commands did this person run in the 30 days before?",
            _usual,
        ),
        check("target", "Which machine and which account are involved?", _target),
        check(
            DID_IT_WORK,
            "Did the same source sign in afterwards?",
            _did_it_work,
            _say_whether_it_worked,
        ),
        check("what_next", "What happened on the machine in the next 60 minutes?", _what_next),
        check(
            "just_before",
            "What happened on the machine 60 minutes before, with sign-ins of 2 hours?",
            _just_before,
        ),
        check("unknown_names", "Which names that do not exist did it try?", _unknown_names),
        check(
            "earlier_unknown_names",
            "Did the usual source of the account try such names in 30 days?",
            _earlier_unknown_names,
        ),
        check("attempts", "Did the sign-ins nearby follow failures?", _attempts),
        check("accounts", "Were the accounts involved used from elsewhere?", _accounts),
        check(
            SERIOUS_ALERTS,
            f"How many alerts of level {SERIOUS_LEVEL} or higher were near, and how many are of"
            " rules we know?",
            _serious_alerts,
        ),
        check(
            "agent_stopped",
            "Did the Wazuh agent of the machine stop within 60 minutes before or after?",
            _agent_stopped,
        ),
        check(
            "takeover_signs",
            "Was a password or crontab changed, did someone become root with su, or did the"
            " rootkit check find something, within 60 minutes before or after?",
            _takeover_signs,
        ),
        check("on_source", "What happened on the source machine 3 hours before?", _on_source),
        check(
            "on_source_attempts",
            "Did the sign-ins on the source machine follow failures?",
            _on_source_attempts,
        ),
        check("who_acted", "Who made the change?", _informs_about_a_change(_who_acted)),
        check("was_planned", "Was the change planned?", _informs_about_a_change(_was_planned)),
    )


def check_order(names: tuple[str, ...], record: Record) -> tuple[str, ...]:
    """For an alert about signing in, whether it worked comes first. No search changes by this:
    that check uses nothing from the others, and the ones that use it come later in both orders."""
    if record.fields.get("activity") not in SIGN_IN_ACTIVITIES:
        return names
    return (DID_IT_WORK, *(name for name in names if name != DID_IT_WORK))


def person_of(record: Record) -> str | None:
    """Who acted. In a sign-in alert that is the account, and in a command alert someone else."""
    fields = record.fields
    if fields.get("activity") == COMMAND:
        return fields.get("acting_account")
    if "source_ip" in fields and fields["rule_id"] not in UNKNOWN_NAME_RULES:
        return fields.get("account")
    return None


def people_involved(
    surroundings: Surroundings, record: Record, found: Iterable[Record]
) -> frozenset[str]:
    """The person of the alert. When it names nobody, the administrators at work near it."""
    if (person := person_of(record)) is not None:
        return frozenset({person}) if surroundings.account(person) else frozenset()
    if "source_ip" in record.fields:
        return frozenset()
    machine = record.fields["machine"]
    people = {
        person_of(item)
        for item in found
        if item.fields.get("activity") == COMMAND
        and item.fields["machine"] == machine
        and is_near(item, record)
    }
    accounts = (surroundings.account(person) for person in people if person)
    return frozenset(
        account.name for account in accounts if account and account.is_administrator_on(machine)
    )


def is_near(item: Record, record: Record) -> bool:
    return abs(item.occurred_at - record.occurred_at) <= NEAR


def source_machines(
    surroundings: Surroundings, record: Record, found: Iterable[Record]
) -> frozenset[str]:
    """Our machines that the activity came from, without the alert's own.

    An alert without a source came from where the people who acted had signed in from.
    """
    own, moment = record.fields["machine"], record.occurred_at
    if "source_ip" in record.fields:
        addresses = {record.fields["source_ip"]}
    else:
        records = tuple(found)
        people = people_involved(surroundings, record, records)
        addresses = {
            item.fields["source_ip"]
            for item in records
            if _is_sign_in(item)
            and "source_ip" in item.fields
            and item.fields["machine"] == own
            and person_of(item) in people
            # A command can be some minutes older than its alert, and the sign-in an hour more.
            and moment - 2 * NEAR <= item.occurred_at <= moment + READING_DELAY
        }
    return frozenset(surroundings.machine_at(address) for address in addresses) - {None, own}


def _plan(
    *described: tuple[str, RecordQuery | RecordCount], facts: tuple[str, ...] = ()
) -> CheckPlan:
    """Each search comes with the words for it, without its time range."""
    return CheckPlan(
        facts=facts,
        searches=tuple(search for _, search in described),
        descriptions=tuple(words for words, _ in described),
    )


def _sign_ins(given: CheckInput) -> str:
    """Without the addition, "no sign-ins" could be read as "nobody signed in"."""
    if _is_sign_in(given.record):
        return f"{_SUCCESSFUL} besides the one in this alert,"
    return _SUCCESSFUL


def _any_of(names: Iterable[str], what: str) -> str:
    """The names, or how many there are."""
    names = sorted(names)
    if len(names) > _MOST_NAMED:
        return f"{len(names)} {what}"
    return " or ".join(names if what == _ADDRESSES else map(_quoted, names))


def _source(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    address = given.record.fields.get("source_ip")
    if address is None:
        return CheckPlan()
    everything = _query(given, _history_start(given), _until_now(given), source_ip=address)
    return _plan(
        (f"{_FAILED_KNOWN}, from {address}", _with(everything, rule_id=REAL_ACCOUNT_RULES)),
        (f"{_sign_ins(given)} from {address}", _with(everything, activity=SIGN_IN)),
        (f"All alerts from {address}", RecordCount(query=everything)),
        facts=(_place_of(surroundings, address),),
    )


def _place_of(surroundings: Surroundings, address: str) -> str:
    if machine := surroundings.machine_at(address):
        return f"{address} is our machine {machine}"
    if surroundings.is_inside(address):
        return f"{address} is inside our network, but not in the asset list"
    return f"{address} is not in our network"


def _rule(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    fields = given.record.fields
    # One fact, because the groups and techniques mean nothing without the rule.
    parts = [
        f"Rule {fields['rule_id']}, level {fields['rule_level']}: {given.record.title}",
        f"Groups: {', '.join(fields['rule_groups'])}",
    ]
    if techniques := fields.get("mitre_techniques"):
        parts.append(f"MITRE techniques: {', '.join(techniques)}")
    if tactics := fields.get("mitre_tactics"):
        parts.append(f"Attack stages: {', '.join(tactics)}")
    return CheckPlan(facts=(". ".join(part.removesuffix(".") for part in parts),))


def _usual(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    fields = given.record.fields
    person = fields.get("acting_account")
    if fields.get("activity") != COMMAND or person is None:
        return CheckPlan()
    start, end = _history_start(given), given.record.occurred_at
    # The command itself cannot be a filter, so a person compares them.
    search = _query(given, start, end, activity=COMMAND, acting_account=person)
    return _plan((f"Administrator commands by {_quoted(person)}", search))


def _target(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    fields = given.record.fields
    machine = fields["machine"]
    facts = [_described(f"Machine {machine!r}", surroundings.machine(machine))]
    names = (fields.get("acting_account"), fields.get("account"))
    for name in dict.fromkeys(name for name in names if name):
        account = surroundings.account(name)
        facts.append(_described(f"Account {name!r}", account))
        if account is None:
            continue
        right = "is" if account.is_administrator_on(machine) else "is not"
        facts.append(f"Account {name!r} {right} an administrator of {machine}")
    return CheckPlan(facts=tuple(facts))


def _described(what: str, asset: Machine | Account | None) -> str:
    if asset is None:
        return f"{what} is not in the asset list"
    importance = asset.importance or "not known"
    return f"{what}: importance {importance}. {asset.description or 'No description'}"


def _did_it_work(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    address = given.record.fields.get("source_ip")
    if address is None:
        return CheckPlan()
    start, end = given.record.occurred_at, _until_now(given)
    search = _query(given, start, end, source_ip=address, activity=SIGN_IN)
    return _plan((f"{_sign_ins(given)} from {address}", search))


def _say_whether_it_worked(record: Record, result: CheckResult) -> str:
    is_sign_in = _is_sign_in(record)
    own = f"The alert itself is a sign-in that worked: {_named(record)}." if is_sign_in else ""
    address = record.fields.get("source_ip")
    if address is None:
        why = "the alert has no source address, so there is no source to follow"
        return f"Did not apply: {why}. {own}".rstrip()
    sign_in = f"{'other ' if is_sign_in else ''}sign-in"
    return f"{own} {_say_what_followed(result, sign_in, address)}".lstrip()


def _say_what_followed(result: CheckResult, sign_in: str, address: str) -> str:
    unknown = f"It is not known whether any {sign_in} from {address} worked since this alert"
    if not result.searches:
        return f"{unknown}, because the check failed."
    (outcome,) = result.searches
    start, end = outcome.search.occurred_from, outcome.search.occurred_before
    searched = f"from {_time(start)} until {_time(end)}"
    if result.records:
        plural = "" if len(result.records) == 1 else "s"
        number = f"{'at least ' if outcome.incomplete else ''}{len(result.records)}"
        found = f"Yes, {number} {sign_in}{plural} from {address} since this alert, {searched}"
        who = _say_who(result.records, is_cut_off=outcome.has_more)
        return f"{found}{who} {_say_what_is_missing(outcome.known_until, end)}".rstrip()
    if outcome.incomplete:
        return f"{unknown}, {searched}. {outcome.problem or 'The list of results is incomplete'}."
    known = outcome.known_until
    # So close to the alert, a sign-in can still be on its way.
    if known is None or known - start < READING_DELAY:
        return f"{unknown}, {searched}. It is not known whether later alerts have arrived."
    nothing = f"{sign_in} from {address} was found since this alert"
    before = "An earlier sign-in, also one just before this alert, is not part of this answer."
    if known < end:
        later = f"Later, until {_time(end)}, is not known."
        return f"Up to {_time(known)}, no {nothing} at {_time(start)}. {later} {before}"
    return f"No {nothing}, {searched}. {before}"


def _say_what_is_missing(known: datetime | None, end: datetime) -> str:
    if known is None:
        return "There can be more, because the time of the newest alert is not known."
    if known < end:
        return f"After {_time(known)}, there can be more that are not known yet."
    return ""


def _say_who(records: tuple[Record, ...], *, is_cut_off: bool) -> str:
    """The earliest sign-ins. The search gives the newest first, so a list that was cut off
    misses the first ones."""
    earliest = sorted(records, key=lambda item: item.occurred_at)[:_MOST_NAMED]
    more = len(records) - len(earliest)
    named = "; ".join(_named(item) for item in earliest) + (f"; and {more} more" if more else "")
    if not is_cut_off:
        return f": {named}."
    return (
        ". Only the newest sign-ins were read, so earlier ones, perhaps the first, are not named."
        f" The earliest of those read: {named}."
    )


def _named(item: Record) -> str:
    account, machine = item.fields.get("account"), item.fields.get("machine")
    where = _quoted(machine) if machine else "a machine without a name"
    return f"{_account(account)} on {where} at {_time(item.occurred_at)}"


def _account(name: str | None) -> str:
    return f"account {_quoted(name)}" if name else "an account without a name"


def _quoted(text: str, what: str = "name") -> str:
    shown = text[:_LONGEST_NAME]
    # An escaped character is up to ten long, and a few such names would fill a whole sentence.
    while len(quoted := repr(shown).translate(_ESCAPED)) > _LONGEST_QUOTED:
        shown = shown[:-1]
    return quoted if shown == text else f"{quoted} ({what} cut off)"


def _time(moment: datetime) -> str:
    """Never rounded, because a rounded time could name a moment that was not searched."""
    return moment.isoformat(timespec="auto" if moment.microsecond % 1000 else "milliseconds")


def _what_next(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    start = given.record.occurred_at
    return _nearby(given, start, start + NEAR, signed_in_from=start)


def _just_before(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    start, signed_in_from = _shortly_before(given.record)
    end = given.record.occurred_at + _MOMENT
    return _nearby(given, start, end, signed_in_from=signed_in_from)


def _shortly_before(record: Record) -> tuple[datetime, datetime]:
    """From when activity counts, and from when sign-ins do. The rules also judge what happened an
    hour ago, by the sign-ins in the hour before that."""
    return record.occurred_at - NEAR, record.occurred_at - 2 * NEAR


def _nearby(
    given: CheckInput, start: datetime, end: datetime, *, signed_in_from: datetime
) -> CheckPlan:
    machine = given.record.fields["machine"]
    place = f"on {_quoted(machine)}"
    everything = _query(given, start, end, machine=machine)
    sign_ins = _query(given, signed_in_from, end, machine=machine, activity=SIGN_IN)
    return _plan(
        (f"{_sign_ins(given)} {place}", sign_ins),
        *(
            (f"{words} {place}", _with(everything, activity=kinds))
            for words, kinds in zip(_KINDS_NEARBY_IN_WORDS, _KINDS_NEARBY, strict=True)
        ),
        (f"{_FAILED_KNOWN}, {place}", _with(everything, rule_id=REAL_ACCOUNT_RULES)),
    )


def _unknown_names(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    """A check of its own, because one scan can fill the whole list."""
    address = given.record.fields.get("source_ip")
    if address is None:
        return CheckPlan()
    moment = given.record.occurred_at
    search = _query(
        given, moment - NEAR, moment + NEAR, source_ip=address, rule_id=UNKNOWN_NAME_RULES
    )
    return _plan((f"{_FAILED_UNKNOWN}, from {address}", search))


def _earlier_unknown_names(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    """Only where a typing mistake is possible, so that a long scan never fills this list."""
    address, person = given.record.fields.get("source_ip"), person_of(given.record)
    account = surroundings.account(person) if person else None
    if (
        address is None
        or account is None
        or surroundings.machine_at(address) not in account.usual_sources
    ):
        return CheckPlan()
    start, end = _history_start(given), _until_now(given)
    search = _query(given, start, end, source_ip=address, rule_id=UNKNOWN_NAME_RULES)
    return _plan((f"{_FAILED_UNKNOWN}, from {address}", search))


def _attempts(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    """Failures on all machines, of the alert's own source and of the sources seen near it."""
    moment, own = given.record.occurred_at, given.record.fields.get("source_ip")
    signed_in = _sources_here(given, moment - 2 * NEAR, _is_sign_in)
    failed = _sources_here(
        given, moment - NEAR, lambda item: item.fields["rule_id"] in REAL_ACCOUNT_RULES
    )
    every_rule = REAL_ACCOUNT_RULES | UNKNOWN_NAME_RULES
    # What happened an hour ago can follow a sign-in an hour earlier, and that one an hour of
    # failures. Failures alone need only the hour around them.
    groups = (
        (
            frozenset({own} - {None}),
            3 * NEAR,
            every_rule if own in signed_in else REAL_ACCOUNT_RULES,
        ),
        (signed_in - {own}, 3 * NEAR, every_rule),
        (failed - signed_in - {own}, 2 * NEAR, REAL_ACCOUNT_RULES),
    )
    return _plan(
        *(
            (
                f"{_FAILED if rules == every_rule else f'{_FAILED_KNOWN},'} from"
                f" {_any_of(some, _ADDRESSES)}",
                _query(
                    given, moment - back, moment + NEAR, source_ip=frozenset(some), rule_id=rules
                ),
            )
            for sources, back, rules in groups
            for some in batched(sorted(sources), _MOST_VALUES, strict=False)
        )
    )


def _is_sign_in(item: Record) -> bool:
    return item.fields.get("activity") == SIGN_IN


def _sources_here(
    given: CheckInput, start: datetime, fits: Callable[[Record], bool]
) -> frozenset[str]:
    """The sources of fitting alerts on the machine, from `start` to an hour after the alert."""
    machine, end = given.record.fields["machine"], given.record.occurred_at + NEAR
    return frozenset(
        item.fields["source_ip"]
        for item in given.earlier
        if "source_ip" in item.fields
        and item.fields["machine"] == machine
        and start <= item.occurred_at <= end
        and fits(item)
    )


def _accounts(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    people = people_involved(surroundings, given.record, given.earlier)
    if not people:
        return CheckPlan()
    moment = given.record.occurred_at
    history = _query(given, _history_start(given), _until_now(given), account=people)
    commands = _query(given, moment - NEAR, moment + NEAR, activity=COMMAND, acting_account=people)
    named = _any_of(people, "accounts")
    return _plan(
        (
            f"{_FAILED} as {named}, where that name exists",
            _with(history, rule_id=REAL_ACCOUNT_RULES),
        ),
        (f"{_sign_ins(given)} as {named}", _with(history, activity=SIGN_IN)),
        (f"Administrator commands by {named}", commands),
    )


def _serious_alerts(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    """Counts, because a search cannot leave out the known rules and a scan would fill a list.

    The known rules are counted first. An alert that arrives in between then gives a difference,
    and never hides one.
    """
    moment, fields = given.record.occurred_at, given.record.fields
    near = _query(given, moment - NEAR, moment + NEAR)
    level = Filter(field="rule_level", operator=FilterOperator.AT_LEAST, value=SERIOUS_LEVEL)
    serious = near.model_copy(update={"filters": (level,)})
    machines = source_machines(surroundings, given.record, given.earlier) | {fields["machine"]}
    places = [(f"on {_any_of(machines, 'machines')}", _with(serious, machine=machines))]
    if address := fields.get("source_ip"):
        places.append((f"from {address}", _with(serious, source_ip=address)))
    serious_words = f"Alerts of level {SERIOUS_LEVEL} or higher"
    return _plan(
        *(
            (words, RecordCount(query=query))
            for place, found in places
            for words, query in (
                (
                    f"{serious_words} of known kinds, {place}",
                    _with(found, rule_id=frozenset(ACTIVITIES)),
                ),
                (f"{serious_words}, {place}", found),
            )
        )
    )


def _agent_stopped(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    moment, machine = given.record.occurred_at, given.record.fields["machine"]
    search = _query(
        given, moment - NEAR, moment + NEAR, machine=machine, rule_id=AGENT_STOPPED_RULES
    )
    return _plan((f"Stopped or disconnected Wazuh agent on {_quoted(machine)}", search))


def _takeover_signs(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    """Sessions have a search of their own, because every sign-in and every `sudo` opens one."""
    moment, machine = given.record.occurred_at, given.record.fields["machine"]
    near = _query(given, moment - NEAR, moment + NEAR, machine=machine)
    place = f"on {_quoted(machine)}"
    return _plan(
        (
            "Password and user crontab changes, su to root or for the first time, and rootkit"
            f" findings {place}",
            _with(near, rule_id=frozenset(TAKEOVER_SIGNS) | {FIRST_SU_RULE}),
        ),
        (
            f"Sessions opened for root {place}",
            _with(near, rule_id=SESSION_OPENED_RULE, account=ROOT),
        ),
    )


def _on_source(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    machines = source_machines(surroundings, given.record, given.earlier)
    if not machines:
        return CheckPlan()
    moment = given.record.occurred_at
    end = moment + _MOMENT
    everything = _query(given, moment - ON_SOURCE, end, machine=machines)
    place = f"on {_any_of(machines, 'machines')}"
    # What happened three hours ago can follow a sign-in an hour earlier.
    sign_ins = _query(given, moment - ON_SOURCE - NEAR, end, machine=machines, activity=SIGN_IN)
    return _plan(
        (f"{_SUCCESSFUL} {place}", sign_ins),
        (
            f"Administrator commands and new accounts {place}",
            _with(everything, activity=frozenset({COMMAND, NEW_ACCOUNT})),
        ),
        (
            f"{_FILES_AND_SERVICES} {place}",
            _with(everything, activity=FILE_ACTIVITIES),
        ),
        (
            f"{_FAILED} {place}",
            _with(everything, rule_id=REAL_ACCOUNT_RULES | UNKNOWN_NAME_RULES),
        ),
    )


def _on_source_attempts(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    machines = source_machines(surroundings, given.record, given.earlier)
    moment = given.record.occurred_at
    start = moment - ON_SOURCE - NEAR
    sources = {
        item.fields["source_ip"]
        for item in given.earlier
        if _is_sign_in(item)
        and "source_ip" in item.fields
        and item.fields["machine"] in machines
        and start <= item.occurred_at <= moment
    }
    rules = REAL_ACCOUNT_RULES | UNKNOWN_NAME_RULES
    return _plan(
        *(
            (
                f"{_FAILED} from {_any_of(some, _ADDRESSES)}",
                _query(given, start - NEAR, moment, source_ip=frozenset(some), rule_id=rules),
            )
            for some in batched(sorted(sources), _MOST_VALUES, strict=False)
        )
    )


def _informs_about_a_change(
    planner: Callable[[Surroundings, CheckInput], CheckPlan],
) -> Callable[[Surroundings, CheckInput], CheckPlan]:
    """For a check about a change that no verdict may depend on. It must not search, because the
    rules look at every alert that a check finds. It must not fail either, because what is missing
    for a verdict names every failed check. So a crash becomes a fact and a problem in a
    result that did not fail."""

    def plan(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
        if given.record.fields.get("activity") not in _CHANGES:
            return CheckPlan()
        try:
            return planner(surroundings, given)
        except Exception as error:  # noqa: BLE001
            crash = describe_crash(error)
            logger.warning("Check without a verdict failed error=%s", crash)
            return CheckPlan(
                facts=(f"This could not be worked out. The check failed: {crash}",), problem=crash
            )

    return plan


def _who_acted(_surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    record = given.record
    if person := record.fields.get("acting_account"):
        return CheckPlan(
            facts=(
                f"The alert names {_account(person)} as the one that made the change. Someone else"
                " can have used that account",
            )
        )
    start, signed_in_from = _shortly_before(record)
    commands = _leads(given, start, COMMAND)
    sign_ins = _leads(given, signed_in_from, SIGN_IN)
    return CheckPlan(
        facts=(
            "Who made the change is not known: the alert names nobody",
            _say_leads(given, "administrator command", start, commands, _ran),
            _say_leads(given, "sign-in", signed_in_from, sign_ins, _signed_in),
            "Possible leads for who made the change come from the other checks. If a check of"
            " what happened before the alert failed or is incomplete, there can be more people"
            " and more alerts",
        ),
        sources=tuple(
            Citation(ref=items[0].ref)
            for leads in (commands, sign_ins)
            for items in leads[:_MOST_NAMED]
        ),
    )


def _leads(given: CheckInput, start: datetime, activity: str) -> list[list[Record]]:
    """The alerts of each person and address, newest first. Each person comes once before anyone
    comes again, so that a busy one does not hide another that was found."""
    machine, moment = given.record.fields["machine"], given.record.occurred_at
    who = "acting_account" if activity == COMMAND else "account"
    leads: dict[tuple[str | None, str | None], list[Record]] = {}
    for item in sorted(given.earlier, key=lambda item: item.occurred_at, reverse=True):
        if (
            item.fields.get("activity") == activity
            and item.fields["machine"] == machine
            and start <= item.occurred_at < moment + _MOMENT
        ):
            # A stolen account shows as a second address.
            leads.setdefault((item.fields.get(who), item.fields.get("source_ip")), []).append(item)
    first = dict(reversed(leads))
    return [leads[lead] for lead in sorted(leads, key=lambda lead: first[lead[0]] != lead[1])]


def _say_leads(
    given: CheckInput,
    what: str,
    start: datetime,
    leads: list[list[Record]],
    describe: Callable[[Record], str],
) -> str:
    """The newest alert of each lead."""
    record = given.record
    where = f"on {_quoted(record.fields['machine'])}, {say_range(start, record.occurred_at)}"
    if not leads:
        return (
            f"The other checks gave no {what} that this person may see {where}. A check that"
            " failed or is incomplete can have missed some"
        )
    named = "; ".join(_say_lead(items, describe) for items in leads[:_MOST_NAMED])
    more = f"; and {len(leads) - _MOST_NAMED} more" if len(leads) > _MOST_NAMED else ""
    return f"Possible leads, not proof. {what.capitalize()}s {where}: {named}{more}"


def _say_lead(items: list[Record], describe: Callable[[Record], str]) -> str:
    number = f" (the newest of {len(items)} found)" if len(items) > 1 else ""
    return f"{describe(items[0])} at {say_time(items[0].occurred_at)}{number}"


def _ran(item: Record) -> str:
    command = item.fields.get("command")
    shown = _quoted(command, "command") if command else "a command that the alert does not show"
    return f"{_account(item.fields.get('acting_account'))} ran {shown}"


def _signed_in(item: Record) -> str:
    source = item.fields.get("source_ip", "an address that the alert does not show")
    return f"{_account(item.fields.get('account'))} from {source}"


def _was_planned(surroundings: Surroundings, given: CheckInput) -> CheckPlan:
    """Never says that a change was not planned: the file need not hold all planned work."""
    fields = given.record.fields
    activity = fields["activity"]
    if activity != SOFTWARE:
        why = f"the file with planned work has no kind for {_CHANGES[activity]}"
        return CheckPlan(facts=(f"Planned work could not be checked: {why}",))
    updates = [
        work
        for work in surroundings.planned
        if work.kind is PlannedKind.SOFTWARE_UPDATE and fields["machine"] in work.machines
    ]
    if not updates:
        why = f"no software update is listed for {_quoted(fields['machine'])}"
        return CheckPlan(facts=(f"Planned work could not be checked: {why}",))
    now = [work for work in updates if surroundings.is_in_hours(work, given.record.occurred_at)]
    # Not in quotes, because these names come from our own file.
    names = ", ".join(work.name for work in now or updates)
    listed = f"the planned work listed for this machine ({names})"
    if not now:
        fact = (
            f"The change does not fit the times of {listed}. It can still have been planned,"
            " because the list can be incomplete"
        )
    elif adds_package(fields.get("log", "")):
        fact = f"The change fits {listed}. That does not show that the change is harmless"
    else:
        fact = (
            f"The change is at the time of {listed}, but an installed or upgraded package could"
            " not be read from the alert. So it is not known whether it belongs to that work"
        )
    return CheckPlan(facts=(fact,))


def _history_start(given: CheckInput) -> datetime:
    return given.record.occurred_at - HISTORY


def _until_now(given: CheckInput) -> datetime:
    # An alert can be newer than `checked_at` when the clocks differ.
    return max(given.checked_at, given.record.occurred_at + _MOMENT)


def _query(
    given: CheckInput, start: datetime, end: datetime, **values: str | frozenset[str]
) -> RecordQuery:
    return RecordQuery(
        access_labels=given.access_labels,
        source=ALERTS.source,
        kinds=frozenset({ALERT_KIND}),
        occurred_from=start,
        occurred_before=end,
        filters=_filters(values),
        limit=_LIMIT,
    )


def _with(query: RecordQuery, **values: str | frozenset[str]) -> RecordQuery:
    return query.model_copy(update={"filters": (*query.filters, *_filters(values))})


def _filters(values: dict[str, str | frozenset[str]]) -> tuple[Filter, ...]:
    return tuple(
        Filter(field=field, operator=FilterOperator.EQUALS, value=value)
        if isinstance(value, str)
        else Filter(field=field, operator=FilterOperator.ANY_OF, value=tuple(sorted(value)))
        for field, value in values.items()
    )
