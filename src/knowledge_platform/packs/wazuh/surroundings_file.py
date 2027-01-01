"""Reads what the rules know about the network from the asset list and a settings file.

Every problem is a ConnectorError that names the file and the key but shows none of the content.
"""

import re
import tomllib
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from datetime import time
from ipaddress import ip_address
from pathlib import Path
from zoneinfo import ZoneInfo

from pydantic import ValidationError

from knowledge_platform.core import ConnectorError
from knowledge_platform.packs.wazuh.files import read_assets, read_text
from knowledge_platform.packs.wazuh.surroundings import (
    EVERY_MACHINE,
    Account,
    Hours,
    Machine,
    PlannedWork,
    Surroundings,
)

_KEYS = frozenset({"networks", "time_zone", "planned"})
_WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_HOURS = re.compile(r"([0-9]{2}):([0-9]{2})-([0-9]{2}):([0-9]{2})")
_ACCOUNT_FACTS = ("usual_sources", "machines", "administrator_on", "hours")


def read_surroundings(assets_file: Path, surroundings_file: Path) -> Surroundings:
    """Read both files and check that they fit together."""
    machines, accounts = _read_inventory(assets_file)
    file = repr(surroundings_file.name)
    content = _read_toml(surroundings_file)
    networks = content.get("networks")
    # A number would be taken for an address.
    if not isinstance(networks, list) or not all(isinstance(item, str) for item in networks):
        raise ConnectorError(f"{file}: networks must be a list of texts")
    time_zone = _parsed(f"{file}: time_zone is not known", _time_zone, content.get("time_zone"))
    tables = content.get("planned", [])
    if not isinstance(tables, list):
        raise ConnectorError(f"{file}: planned must be a list of tables")
    planned = tuple(
        _planned_work(f"{file}, planned {number}", table)
        for number, table in enumerate(tables, start=1)
    )
    _refuse_repeated(f"{file}: planned has the same name twice", (item.name for item in planned))
    _check_planned_names(file, planned, machines, accounts)
    surroundings = _parsed(
        file,
        lambda _: Surroundings(
            networks=networks,
            time_zone=time_zone,
            machines=machines,
            accounts=accounts,
            planned=planned,
        ),
    )
    for machine in machines:
        if machine.address is not None and not surroundings.is_inside(machine.address):
            raise ConnectorError(f"{assets_file.name!r}: an address is in none of the networks")
    return surroundings


def _read_inventory(path: Path) -> tuple[tuple[Machine, ...], tuple[Account, ...]]:
    machines: list[Machine] = []
    accounts: list[Account] = []
    used: list[tuple[str, str, frozenset[str]]] = []
    for item in read_assets(path):
        row = item.content
        if row["type"] == "machine":
            if any(row.get(name) for name in _ACCOUNT_FACTS):
                raise ConnectorError(f"{item.where}: only an account can have these facts")
            address = _parsed(f"{item.where}: address is not valid", _address, row["address"])
            fields = {**_described(row), "address": address}
            machines.append(_parsed(item.where, lambda given: Machine(**given), fields))
        elif row["type"] == "account":
            fields = _described(row)
            for name in ("usual_sources", "machines", "administrator_on"):
                fields[name] = frozenset((row.get(name) or "").split())
                used.append((item.where, name, fields[name]))
            if row.get("hours"):
                fields["hours"] = _parsed(
                    f"{item.where}: hours are not valid", _hours, row["hours"]
                )
            accounts.append(_parsed(item.where, lambda given: Account(**given), fields))
        else:
            raise ConnectorError(f"{item.where}: type must be machine or account")
    file = repr(path.name)
    _refuse_repeated(f"{file}: the same machine is there twice", (item.name for item in machines))
    _refuse_repeated(f"{file}: the same account is there twice", (item.name for item in accounts))
    addresses = (item.address for item in machines if item.address is not None)
    _refuse_repeated(f"{file}: two machines have the same address", addresses)
    known = {item.name for item in machines}
    for where, name, values in used:
        every = set() if name == "usual_sources" else {EVERY_MACHINE}
        if values - known - every:
            raise ConnectorError(f"{where}: {name} has a machine that is not in the list")
    return tuple(machines), tuple(accounts)


def _described(row: Mapping[str, str]) -> dict[str, object]:
    # An empty cell counts as missing.
    return {
        "name": row["name"],
        "importance": row["importance"] or None,
        "description": row["description"] or None,
    }


def _read_toml(path: Path) -> dict[str, object]:
    text, _ = read_text(path)
    content = _parsed(f"{path.name!r}: is not valid TOML", tomllib.loads, text)
    if content.keys() - _KEYS:
        raise ConnectorError(f"{path.name!r}: has an unknown key")
    return content


def _planned_work(where: str, table: object) -> PlannedWork:
    if not isinstance(table, Mapping):
        raise ConnectorError(f"{where}: must be a table")
    hours = _parsed(f"{where}: hours are not valid", _hours, table.get("hours"))
    weekdays = _parsed(f"{where}: weekdays are not valid", _weekdays, table.get("weekdays", []))
    return _parsed(
        where, lambda given: PlannedWork(**given), {**table, "hours": hours, "weekdays": weekdays}
    )


def _check_planned_names(
    file: str,
    planned: Iterable[PlannedWork],
    machines: Iterable[Machine],
    accounts: Iterable[Account],
) -> None:
    addresses = {item.name: item.address for item in machines}
    known_accounts = {item.name for item in accounts}
    for number, item in enumerate(planned, start=1):
        for key, names, known in (
            ("source", {item.source} - {None}, addresses.keys()),
            ("machines", item.machines, addresses.keys()),
            ("account", {item.account} - {None}, known_accounts),
        ):
            if names - known:
                raise ConnectorError(
                    f"{file}, planned {number}: {key} has a name that is not in the asset list"
                )
        if item.source is not None and addresses[item.source] is None:
            raise ConnectorError(
                f"{file}, planned {number}: source has no address in the asset list"
            )


def _parsed[GivenT, ResultT](
    problem: str, parse: Callable[[GivenT], ResultT], given: GivenT = None
) -> ResultT:
    """Parse one value. The error is raised afterwards, so that no content is attached to it."""
    try:
        return parse(given)
    except ValidationError as error:
        problem = f"{problem}: {_describe(error)}"
    # OSError and LookupError come from an unknown time zone.
    except ValueError, TypeError, LookupError, OSError, RecursionError:
        pass
    raise ConnectorError(problem)


def _describe(error: ValidationError) -> str:
    """Name the known keys that are wrong. An unknown key is text from the file."""
    found = error.errors(include_input=False, include_url=False, include_context=False)
    if any(item["type"] == "extra_forbidden" for item in found):
        return "has an unknown key"
    keys = sorted({str(item["loc"][0]) for item in found if item["loc"]})
    return f"wrong or missing: {', '.join(keys)}" if keys else "lacks a key that its kind needs"


def _refuse_repeated(problem: str, names: Iterable[str]) -> None:
    if any(count > 1 for count in Counter(names).values()):
        raise ConnectorError(problem)


def _address(value: str) -> str | None:
    return str(ip_address(value)) if value else None


def _time_zone(value: object) -> ZoneInfo:
    if not isinstance(value, str) or not value:
        raise ValueError("must be a name")
    return ZoneInfo(value)


def _hours(value: object) -> Hours:
    match = _HOURS.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("must be HH:MM-HH:MM")
    start_hour, start_minute, end_hour, end_minute = (int(part) for part in match.groups())
    return Hours(start=time(start_hour, start_minute), end=time(end_hour, end_minute))


def _weekdays(value: object) -> frozenset[int]:
    if not isinstance(value, list):
        raise TypeError("must be a list")
    return frozenset(_WEEKDAYS.index(name) for name in value)
