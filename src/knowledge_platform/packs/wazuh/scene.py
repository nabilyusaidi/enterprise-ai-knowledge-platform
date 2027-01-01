"""The alerts of one investigation, arranged for the rules, with what the surroundings explain."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime, timedelta
from ipaddress import IPv6Address, ip_address, ip_network
from itertools import batched
from typing import NamedTuple

from knowledge_platform.core import CaseFile, Record
from knowledge_platform.packs.wazuh import alert_text
from knowledge_platform.packs.wazuh.checks import (
    COMMAND,
    FAILURE_ACTIVITIES,
    NEAR,
    READING_DELAY,
    REAL_ACCOUNT_RULES,
    SERIOUS_ALERTS,
    SERIOUS_LEVEL,
    SIGN_IN,
    SOFTWARE,
    UNKNOWN_NAME_RULES,
    people_involved,
    person_of,
)
from knowledge_platform.packs.wazuh.mapping import ACTIVITIES
from knowledge_platform.packs.wazuh.surroundings import (
    Hours,
    PlannedKind,
    PlannedWork,
    Surroundings,
)

# How long a command may take to show its effect.
AT_WORK = timedelta(minutes=10)

# Private and shared addresses. One that is not in our networks may still be ours, so it is never
# "outside". Providers and private networks between offices use 100.64.0.0/10.
_PRIVATE = tuple(
    ip_network(text)
    for text in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)


class Met(NamedTuple):
    """What a rule found: the reason, and the alerts that prove it."""

    reason: str
    records: tuple[Record, ...]


type Finder = Callable[[Scene, Record], Met | None]


class TrustedCommand(NamedTuple):
    """A command of an administrator who signed in from the usual source just before."""

    command: Record
    sign_in: Record


class Scene:
    def __init__(self, case: CaseFile, surroundings: Surroundings) -> None:
        self.surroundings = surroundings
        self.record = case.record
        self.records = case.records
        self.unknown_serious = _count_unknown_serious(case)
        self.people = people_involved(surroundings, case.record, case.records)
        self._machines = {
            item.address: item.name for item in surroundings.machines if item.address is not None
        }
        self._accounts = {item.name: item for item in surroundings.accounts}
        self._failures: dict[str, list[Record]] = defaultdict(list)
        self._sign_ins: dict[str, list[Record]] = defaultdict(list)
        self._sign_ins_on: dict[str, list[Record]] = defaultdict(list)
        self._commands_on: dict[str, list[Record]] = defaultdict(list)
        for item in self.records:
            fields = item.fields
            if fields.get("activity") == COMMAND:
                self._commands_on[fields["machine"]].append(item)
            if "source_ip" not in fields or self.planned(item):
                continue
            if fields["rule_id"] in REAL_ACCOUNT_RULES | UNKNOWN_NAME_RULES:
                self._failures[fields["source_ip"]].append(item)
            elif fields.get("activity") == SIGN_IN:
                self._sign_ins[fields["source_ip"]].append(item)
                self._sign_ins_on[fields["machine"]].append(item)

    def failures_from(self, source: str) -> Sequence[Record]:
        """Failed sign-ins that are not planned work, oldest first."""
        return self._failures.get(source, [])

    def sign_ins_from(self, source: str) -> Sequence[Record]:
        """Sign-ins that are not planned work, oldest first."""
        return self._sign_ins.get(source, [])

    def sign_ins_before(self, record: Record) -> Sequence[Record]:
        """Sign-ins on the machine of the alert in the hour up to it, oldest first."""
        found = self._sign_ins_on.get(record.fields["machine"], [])
        return between(found, record.occurred_at - NEAR, record.occurred_at + READING_DELAY)

    def is_within_habits(self, name: str | None, record: Record) -> bool:
        """From a usual source, on a machine the account uses and within its hours.

        False when the hours are not known.
        """
        account, source = self._accounts.get(name), record.fields.get("source_ip")
        return (
            account is not None
            and account.hours is not None
            and source is not None
            and self.is_usual_source(name, source)
            and account.uses(record.fields["machine"])
            and is_within(
                account.hours, record.occurred_at.astimezone(self.surroundings.time_zone)
            )
        )

    def is_outside(self, address: str) -> bool:
        """True only for an address that cannot be one of ours."""
        found = ip_address(address)
        if isinstance(found, IPv6Address) and found.ipv4_mapped is not None:
            found = found.ipv4_mapped
        return not (
            self.surroundings.is_inside(str(found))
            or found.is_loopback
            or found.is_link_local
            or found.is_unspecified
            or any(found in network for network in _PRIVATE)
        )

    def is_usual_source(self, account: str | None, address: str) -> bool:
        known = self._accounts.get(account) if account is not None else None
        machine = self._machines.get(address)
        return known is not None and machine is not None and machine in known.usual_sources

    def is_administrator(self, account: str | None, machine: str) -> bool:
        known = self._accounts.get(account) if account is not None else None
        return known is not None and known.is_administrator_on(machine)

    def is_known_name(self, account: str | None) -> bool:
        """In the asset list. Such a name can be unknown on one machine and real on another."""
        return account in self._accounts

    def planned(self, record: Record) -> PlannedWork | None:
        """The planned work that explains this one alert."""
        return next(
            (work for work in self.surroundings.planned if self._explains(work, record)), None
        )

    def is_in_hours(self, work: PlannedWork, moment: datetime) -> bool:
        local = moment.astimezone(self.surroundings.time_zone)
        return (not work.weekdays or local.weekday() in work.weekdays) and is_within(
            work.hours, local
        )

    def trusted_commands(self, record: Record) -> list[TrustedCommand]:
        """What trusted administrators did on the machine in the minutes before the alert."""
        commands = between(
            self._commands_on.get(record.fields["machine"], []),
            record.occurred_at - AT_WORK,
            record.occurred_at + READING_DELAY,
        )
        found = ((command, self.trusted_sign_in(command)) for command in commands)
        return [TrustedCommand(command, sign_in) for command, sign_in in found if sign_in]

    def trusted_sign_in(self, command: Record) -> Record | None:
        """The last sign-in of the administrator who ran it, when it came from a usual source."""
        person = person_of(command)
        if not self.is_administrator(person, command.fields["machine"]):
            return None
        own = [item for item in self.sign_ins_before(command) if person_of(item) == person]
        if own and self.is_usual_source(person, own[-1].fields["source_ip"]):
            return own[-1]
        return None

    def _explains(self, work: PlannedWork, record: Record) -> bool:
        fields = record.fields
        if work.machines and fields["machine"] not in work.machines:
            return False
        if not self.is_in_hours(work, record.occurred_at):
            return False
        activity = fields.get("activity")
        if work.kind is PlannedKind.SOFTWARE_UPDATE:
            return activity == SOFTWARE and alert_text.adds_package(fields.get("log", ""))
        if self._machines.get(fields.get("source_ip")) != work.source:
            return False
        if "account" not in fields:
            # The login system does not name an account that does not exist.
            return activity in FAILURE_ACTIVITIES
        if work.kind is PlannedKind.UNKNOWN_NAMES:
            return fields["rule_id"] in UNKNOWN_NAME_RULES and not self.is_known_name(
                fields["account"]
            )
        return fields["account"] == work.account and (
            activity == SIGN_IN or activity in FAILURE_ACTIVITIES
        )


def is_within(hours: Hours, local: datetime) -> bool:
    """Both ends count as whole minutes: 23:59:30 is within 00:00 to 23:59."""
    return hours.start <= local.time().replace(second=0, microsecond=0) <= hours.end


def between(records: Sequence[Record], start: datetime, end: datetime) -> Sequence[Record]:
    """Both ends included. The records must be in order of time."""
    first = bisect_left(records, start, key=_moment)
    return records[first : bisect_right(records, end, key=_moment)]


def count_attempts(failures: Iterable[Record]) -> int:
    """The server can write two lines for one attempt on a name that does not exist."""
    first_lines: Counter[tuple[str, str]] = Counter()
    second_lines: Counter[tuple[str, str]] = Counter()
    others = 0
    for item in failures:
        line = alert_text.unknown_name_line(item.fields.get("log", ""))
        if line is None:
            others += 1
            continue
        lines = second_lines if line.is_refused_password else first_lines
        lines[item.fields["machine"], line.process] += 1
    # The union keeps the higher count of each connection.
    return others + (first_lines | second_lines).total()


def _count_unknown_serious(case: CaseFile) -> int:
    """Serious alerts nearby of rules that we do not know, without the investigated one."""
    searches = next((item.searches for item in case.results if item.name == SERIOUS_ALERTS), ())
    counts = [item.count for item in searches if item.count is not None]
    if len(counts) < len(searches):
        # A failed search already stops noise, and the other counts say nothing without it.
        return 0
    fields = case.record.fields
    own = int(fields["rule_level"] >= SERIOUS_LEVEL and fields["rule_id"] not in ACTIVITIES)
    # Each place has a count of the known rules and then one of all rules. An alert can be in both
    # places, so the numbers are not added up.
    return max(
        (everything - known - own for known, everything in batched(counts, 2, strict=True)),
        default=0,
    )


def _moment(record: Record) -> datetime:
    return record.occurred_at
