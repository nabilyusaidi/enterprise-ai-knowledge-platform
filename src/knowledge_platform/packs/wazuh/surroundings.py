"""What the rules know about the network besides the alerts: machines, accounts, planned work."""

from datetime import datetime, time
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network, ip_address
from typing import Annotated, Self
from zoneinfo import ZoneInfo

from pydantic import Field, Strict, model_validator

from knowledge_platform.core import ReadOnlyModel, RequiredText

EVERY_MACHINE = "*"

type Weekday = Annotated[int, Strict(), Field(ge=0, le=6)]


class Hours(ReadOnlyModel):
    """A stretch of one day, including both ends. It cannot pass midnight."""

    start: time
    end: time

    @model_validator(mode="after")
    def _goes_forward(self) -> Self:
        if self.start >= self.end:
            raise ValueError("the end must be later than the start")
        return self

    def include(self, local: datetime) -> bool:
        """Both ends count as whole minutes: 23:59:30 is within 00:00 to 23:59."""
        return self.start <= local.time().replace(second=0, microsecond=0) <= self.end


class _Asset(ReadOnlyModel):
    """`importance` says how bad it is when someone else controls it."""

    name: RequiredText
    importance: RequiredText | None = None
    description: RequiredText | None = None


class Machine(_Asset):
    address: RequiredText | None = None


class Account(_Asset):
    """`usual_sources`, `machines` and `administrator_on` hold names of machines.

    `machines` and `administrator_on` can hold `*` for every machine. `hours` is None when the
    asset list does not give them.
    """

    usual_sources: frozenset[RequiredText] = frozenset()
    machines: frozenset[RequiredText] = frozenset()
    administrator_on: frozenset[RequiredText] = frozenset()
    hours: Hours | None = None

    def is_administrator_on(self, machine: str) -> bool:
        return bool(self.administrator_on & {EVERY_MACHINE, machine})

    def uses(self, machine: str) -> bool:
        return bool(self.machines & {EVERY_MACHINE, machine})


class PlannedKind(StrEnum):
    UNKNOWN_NAMES = "unknown_names"  # tries accounts that do not exist, and never signs in
    SIGN_IN_TEST = "sign_in_test"  # a fixed number of wrong passwords, then one sign-in
    SOFTWARE_UPDATE = "software_update"  # the machine updates its own software


class PlannedWork(ReadOnlyModel):
    """Work that raises alerts on purpose. Empty `weekdays` or `machines` mean every one."""

    name: RequiredText
    kind: PlannedKind
    source: RequiredText | None = None
    account: RequiredText | None = None
    machines: frozenset[RequiredText] = frozenset()
    weekdays: frozenset[Weekday] = frozenset()
    hours: Hours
    failures: Annotated[int, Strict(), Field(ge=1, le=1000)] | None = None

    @model_validator(mode="after")
    def _has_what_its_kind_needs(self) -> Self:
        if self.kind is not PlannedKind.SOFTWARE_UPDATE and self.source is None:
            raise ValueError("needs a source")
        if self.kind is PlannedKind.SIGN_IN_TEST and None in (self.account, self.failures):
            raise ValueError("needs an account and a number of failures")
        if self.kind is PlannedKind.SOFTWARE_UPDATE and not self.machines:
            raise ValueError("needs the machines")
        return self


class Surroundings(ReadOnlyModel):
    networks: Annotated[tuple[IPv4Network | IPv6Network, ...], Field(min_length=1)]
    time_zone: ZoneInfo
    machines: tuple[Machine, ...]
    accounts: tuple[Account, ...]
    planned: tuple[PlannedWork, ...] = ()

    def is_in_hours(self, work: PlannedWork, moment: datetime) -> bool:
        local = moment.astimezone(self.time_zone)
        return (not work.weekdays or local.weekday() in work.weekdays) and work.hours.include(
            local
        )

    def is_inside(self, address: str) -> bool:
        return any(ip_address(address) in network for network in self.networks)

    def machine_at(self, address: str) -> str | None:
        return next((item.name for item in self.machines if item.address == address), None)

    def machine(self, name: str) -> Machine | None:
        return next((item for item in self.machines if item.name == name), None)

    def account(self, name: str) -> Account | None:
        return next((item for item in self.accounts if item.name == name), None)
