"""Reads the hand-written test cases and refuses the ones that cannot be made.

Every error names the case, and the event when one is to blame. An error in a closed part names
only the part and the number of the case, unless the reader was asked for that part.
"""

import csv
import ipaddress
import math
import posixpath
import re
import tomllib
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

PARTS = ("building", "kept-aside", "kept-aside-2")
# Whoever writes rules may not see these cases, also not in an error message.
CLOSED_PARTS = frozenset({"kept-aside", "kept-aside-2"})
KINDS = (
    "changed-file",
    "failed-logins",
    "failed-then-success",
    "new-service",
    "new-user",
    "normal-activity",
)
VERDICTS = ("real", "noise", "needs a person")
OUR_NETWORK = ipaddress.ip_network("10.20.30.0/24")
# The last three are reserved for documentation, so they belong to nobody.
KNOWN_NETWORKS = (
    OUR_NETWORK,
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
# These name no machine, but settings files use them.
LOCAL_NETWORKS = (ipaddress.ip_network("0.0.0.0/32"), ipaddress.ip_network("127.0.0.0/8"))
IP_ADDRESS = re.compile(r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")

_CASE_ID = re.compile(r"[a-z][a-z0-9-]*")
# Any other id could tell what a closed case is about.
_CASE_NUMBER = re.compile(r"[a-z]\d+")
_REQUIRED = {"id", "kind", "machine", "begins", "verdict", "reason", "start", "events"}
_OPTIONAL = {
    "start_rule",
    "new_administrators",
    "files",
    "must_find",
    "nothing_found",
    "misleading",
    "note",
}
TEXT, NUMBER = (str,), (int, float)
# For each kind of event: the required values, and the optional ones with what they are when left
# out. None means that the script works the value out.
_EVENT_VALUES: Mapping[str, tuple[dict[str, tuple], dict[str, tuple]]] = {
    "sign-in": (
        {"account": TEXT, "from": TEXT},
        {"method": (*TEXT, "password"), "lasts": (*NUMBER, 300)},
    ),
    "failed-sign-ins": (
        {"account": TEXT, "from": TEXT},
        # Uneven attempts come at the speed of a person, even ones from a program.
        {
            "count": (int, 1),
            "every": (*NUMBER, 1),
            "exists": (bool, True),
            "uneven": (bool, False),
        },
    ),
    "command": (
        {"account": TEXT, "command": TEXT},
        {"directory": (*TEXT, None), "lasts": (*NUMBER, 0.003)},
    ),
    "new-account": (
        {"name": TEXT, "uid": (int,), "gid": (int,), "home": TEXT, "shell": TEXT},
        {},
    ),
    "file": (
        {"path": TEXT, "action": TEXT},
        {"text": (*TEXT, None), "old": (*TEXT, None), "new": (*TEXT, None)},
    ),
    "software": (
        {"action": TEXT, "package": TEXT, "version": TEXT},
        {"old_version": (*TEXT, ""), "lasts": (*NUMBER, 0)},
    ),
}
_CHOICES = {
    ("sign-in", "method"): ("password", "publickey"),
    ("software", "action"): ("install", "upgrade", "remove"),
    ("file", "action"): ("add", "replace", "append", "delete"),
}
_FILE_TEXTS = {"add": {"text"}, "append": {"text"}, "replace": {"old", "new"}, "delete": set()}
_MAX_FAILURES = 200
# A case tells one short story. The limits also stop a typing mistake from running for hours.
_MAX_SECONDS = {"at": 86_400, "lasts": 86_400, "every": 3_600}
_ACCOUNT_NAME = re.compile(r"[a-z_][a-z0-9_-]*")


@dataclass(frozen=True)
class Machine:
    name: str
    address: str
    agent_id: str


@dataclass(frozen=True)
class Event:
    # Time after the start of the case.
    at_us: int
    do: str
    machine: str
    label: str | None
    values: Mapping[str, object]


@dataclass(frozen=True)
class Case:
    id: str
    part: str
    kind: str
    begins: datetime
    start: str
    start_rule: str | None
    events: tuple[Event, ...]
    new_administrators: frozenset[str] = frozenset()
    # Files that are there before the case, by path.
    files: Mapping[str, str] = field(default_factory=dict)

    @property
    def machines(self) -> tuple[str, ...]:
        return tuple(sorted({event.machine for event in self.events}))


def read_machines(path: Path) -> dict[str, Machine]:
    """Reads the machines with an address from the asset list."""
    with path.open(encoding="utf-8", newline="") as file:
        rows = [row for row in csv.DictReader(file, strict=True) if row["type"] == "machine"]
    machines = {}
    for number, row in enumerate((row for row in rows if row["address"]), start=1):
        if not _is_in(row["address"], (OUR_NETWORK,)):
            raise ValueError(f"{path.name}: {row['name']} is not in our network {OUR_NETWORK}")
        machines[row["name"]] = Machine(row["name"], row["address"], f"{number:03}")
    return machines


@contextmanager
def hide_closed(part: str, asked: str | None, case_id: str | None = None) -> Iterator[None]:
    """Lets an error in a closed part name only the part and the case, unless it was asked for."""
    if part not in CLOSED_PARTS or part == asked:
        yield
        return
    place = part
    if case_id is not None:
        is_number = _CASE_NUMBER.fullmatch(case_id)
        place = f"case {case_id} in {part}" if is_number else f"a case without a number in {part}"
    try:
        yield
    except OSError:
        # Names a file, and never what is in it.
        raise
    except Exception:  # noqa: BLE001 - any error text could show what the case tells
        text = f"something is wrong with {place}. To see what, run make_alerts.py --part {part}"
        raise ValueError(text) from None


def read_cases(folder: Path, asked: str | None = None) -> list[Case]:
    """Reads the cases of every part. Errors in a closed part stay vague, unless it is `asked`."""
    machines = read_machines(folder / "assets.csv")
    cases = []
    for part in PARTS:
        with hide_closed(part, asked):
            tables = _read_tables(folder / part / "cases.toml", part)
        for table in tables:
            with hide_closed(part, asked, str(table.get("id"))):
                case = read_case(table, part, machines)
                if part in CLOSED_PARTS and not _CASE_NUMBER.fullmatch(case.id):
                    raise ValueError(f"case {case.id}: the id must be a number such as n01")
                cases.append(case)
    counts = Counter(case.id for case in cases)
    if repeated := sorted(name for name, count in counts.items() if count > 1):
        raise ValueError(f"case ids used more than once: {', '.join(repeated)}")
    return cases


def _read_tables(path: Path, part: str) -> list[Mapping[str, object]]:
    try:
        content = tomllib.loads(path.read_text(encoding="utf-8"))
        _check_names(content, {"case"}, {"checked_by"})
        tables = _tables("case", content["case"])
        if not tables:
            raise ValueError("there are no cases")
    except ValueError as error:
        raise ValueError(f"{part}/cases.toml: {error}") from None
    return tables


def read_case(table: Mapping[str, object], part: str, machines: Mapping[str, Machine]) -> Case:
    name = str(table.get("id", "without an id"))
    try:
        return _read_case(table, part, machines)
    except ValueError as error:
        raise ValueError(f"case {name}: {error}") from None


def unknown_addresses(text: str) -> list[str]:
    """Returns the IPv4 addresses that are neither ours nor reserved for documentation."""
    networks = KNOWN_NETWORKS + LOCAL_NETWORKS
    return [found for found in IP_ADDRESS.findall(text) if not _is_in(found, networks)]


def _read_case(table: Mapping[str, object], part: str, machines: Mapping[str, Machine]) -> Case:
    _check_names(table, _REQUIRED, _OPTIONAL)
    texts = ("id", "kind", "machine", "verdict", "reason", "start")
    for name in (*texts, *({"start_rule", "note"} & table.keys())):
        if not isinstance(table[name], str) or not table[name]:
            raise ValueError(f"{name} must be a text")
    if not _CASE_ID.fullmatch(table["id"]):
        raise ValueError("the id may hold small letters, digits and hyphens")
    _check_choice("kind", table["kind"], KINDS)
    _check_choice("verdict", table["verdict"], VERDICTS)
    begins = table["begins"]
    if not isinstance(begins, datetime) or begins.tzinfo is None:
        raise ValueError("begins must be a time with a time zone, such as 2026-11-03T08:10:00Z")
    events = _read_events(table, machines)
    labels = {event.label for event in events if event.label}
    if table["start"] not in labels:
        raise ValueError(f"no event has the start label {table['start']!r}")
    _check_evidence(table, labels)
    for name in ("nothing_found", "misleading", "new_administrators"):
        _check_texts(name, table.get(name, []))
    return Case(
        id=table["id"],
        part=part,
        kind=table["kind"],
        begins=begins.astimezone(UTC),
        start=table["start"],
        start_rule=table.get("start_rule"),
        events=events,
        new_administrators=frozenset(table.get("new_administrators", [])),
        files=_read_files(table.get("files", [])),
    )


def _read_events(
    table: Mapping[str, object], machines: Mapping[str, Machine]
) -> tuple[Event, ...]:
    tables = _tables("events", table["events"])
    if not tables:
        raise ValueError("events must hold at least one event")
    events = []
    for number, values in enumerate(tables, start=1):
        try:
            events.append(_read_event(values, table["machine"], machines))
        except ValueError as error:
            raise ValueError(f"event {number}: {error}") from None
    return tuple(sorted(events, key=lambda event: event.at_us))


def _read_event(
    table: Mapping[str, object], default_machine: str, machines: Mapping[str, Machine]
) -> Event:
    do = table.get("do")
    _check_choice("do", do, tuple(_EVENT_VALUES))
    required, optional = _EVENT_VALUES[do]
    _check_names(table, {"at", "do", *required}, {"label", "machine", *optional})
    at = table["at"]
    if isinstance(at, bool) or not isinstance(at, NUMBER):
        raise ValueError("at must be a number of seconds")
    _check_number("at", at)
    values = {name: default[-1] for name, default in optional.items()}
    types = required | {name: default[:-1] for name, default in optional.items()}
    for name in types.keys() & table.keys():
        value = table[name]
        # In Python a bool is also an int.
        if not isinstance(value, types[name]) or (
            isinstance(value, bool) and bool not in types[name]
        ):
            raise ValueError(f"{name} has the wrong type")
        if isinstance(value, NUMBER):
            _check_number(name, value)
        if isinstance(value, str):
            _check_addresses(value)
        if value == "" and name in required:
            raise ValueError(f"{name} must not be empty")
        # A line break would start a new log line.
        if isinstance(value, str) and do != "file" and re.search(r"[\x00-\x1f\x7f]", value):
            raise ValueError(f"{name} holds a control character")
        values[name] = value
    for (kind, name), choices in _CHOICES.items():
        if kind == do:
            _check_choice(name, values[name], choices)
    machine = table.get("machine", default_machine)
    if not isinstance(machine, str) or machine not in machines:
        raise ValueError(f"machine {machine!r} has no address in the asset list")
    label = table.get("label")
    if label is not None and (not isinstance(label, str) or not label):
        raise ValueError("label must be a text")
    _check_details(do, values)
    return Event(round(at * 1_000_000), do, machine, label, values)


def _check_details(do: str, values: Mapping[str, object]) -> None:
    if "from" in values and not _is_in(values["from"], KNOWN_NETWORKS):
        raise ValueError(f"unknown address {values['from']}")
    if do == "failed-sign-ins" and not 1 <= values["count"] <= _MAX_FAILURES:
        raise ValueError(f"count must be 1 to {_MAX_FAILURES}")
    if do == "software" and (values["action"] == "upgrade") != bool(values["old_version"]):
        raise ValueError("an upgrade, and only an upgrade, needs old_version")
    if do == "new-account" and not _ACCOUNT_NAME.fullmatch(values["name"]):
        raise ValueError("the name of an account may hold small letters, digits, _ and -")
    if do == "file":
        _check_path(values["path"])
        given = {name for name in ("text", "old", "new") if values[name] is not None}
        if given != _FILE_TEXTS[values["action"]]:
            wanted = " and ".join(sorted(_FILE_TEXTS[values["action"]])) or "no text"
            raise ValueError(f"{values['action']} needs {wanted}")


def _check_evidence(table: Mapping[str, object], labels: set[str]) -> None:
    for item in _tables("must_find", table.get("must_find", [])):
        _check_names(item, {"fact", "labels"}, set())
        _check_texts("labels", item["labels"])
        if unknown := sorted(set(item["labels"]) - labels):
            raise ValueError(f"must_find names a label that no event has: {', '.join(unknown)}")


def _read_files(tables: object) -> dict[str, str]:
    files = {}
    for table in _tables("files", tables):
        _check_names(table, {"path", "text"}, set())
        _check_texts("path and text", list(table.values()))
        _check_path(table["path"])
        _check_addresses(table["text"])
        files[table["path"]] = table["text"]
    return files


def _check_path(path: str) -> None:
    # Wazuh watches only this folder.
    if not path.startswith("/etc/") or posixpath.normpath(path) != path:
        raise ValueError("a path must be a file under /etc, in its shortest form")


def _check_number(name: str, value: float) -> None:
    if not math.isfinite(value) or not 0 <= value <= _MAX_SECONDS.get(name, math.inf):
        limit = f" to {_MAX_SECONDS[name]}" if name in _MAX_SECONDS else " or more"
        raise ValueError(f"{name} must be 0{limit}")


def _check_addresses(text: str) -> None:
    if addresses := unknown_addresses(text):
        raise ValueError(f"unknown address {addresses[0]}")


def _tables(name: str, value: object) -> list[Mapping[str, object]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{name} must be a list of tables")
    return value


def _check_names(table: Mapping[str, object], required: set[str], optional: set[str]) -> None:
    if missing := sorted(required - table.keys()):
        raise ValueError(f"missing: {', '.join(missing)}")
    if unknown := sorted(table.keys() - required - optional):
        raise ValueError(f"unknown: {', '.join(unknown)}")


def _check_choice(name: str, value: object, choices: tuple[str, ...]) -> None:
    if value not in choices:
        raise ValueError(f"{name} must be one of: {', '.join(choices)}")


def _check_texts(name: str, values: object) -> None:
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError(f"{name} must be a list of texts")


def _is_in(address: str, networks: tuple[ipaddress.IPv4Network, ...]) -> bool:
    try:
        return any(ipaddress.ip_address(address) in network for network in networks)
    except ValueError:
        return False
