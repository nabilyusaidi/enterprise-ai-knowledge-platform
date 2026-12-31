"""Turns the events of a case into the log lines and file changes of one machine, with their times.

A case can last hours. Wazuh only remembers failed sign-ins, for at most five minutes, so every
other pause is made short. Where the count must start again, the server gets an empty memory.
"""

import hashlib
import itertools
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from read_cases import Case, Event

STARTING_FILES = Path(__file__).parent / "machine"
AUTH_LOG = "/var/log/auth.log"
DPKG_LOG = "/var/log/dpkg.log"

SECOND_US = 1_000_000
# How long Wazuh links an event to the failures before it. Rule 40112, for a sign-in, looks back
# longest of the rules for sign-ins. Rule 40501 is for a new account.
SIGN_IN_MEMORY_US = 240 * SECOND_US
ACCOUNT_MEMORY_US = 300 * SECOND_US
# Longer than Wazuh needs to pick up a log line, so the alerts keep their order.
SHORT_PAUSE_US = 3 * SECOND_US
# PAM reports a wrong password at once, the SSH server after a delay.
FAILURE_DELAY_US = 1_600_000
LOCK_US = 60_000
FIRST_PERSON_ID = 1000
FIRST_FREE_ID = 1006
# The same on every machine, and in machine/etc/passwd.
ACCOUNT_IDS = {
    "root": 0,
    "tomas": 1001,
    "ines": 1002,
    "priya": 1003,
    "kofi": 1004,
    "svc-backup": 1005,
}


@dataclass(frozen=True)
class Step:
    """One log line, or one change of a file."""

    at_us: int
    # Position of the event in the case.
    event: int
    path: str
    # The log line, the added text or the new content. None deletes the file.
    text: str | None
    # log, append, replace or delete
    how: str
    is_failure: bool = False
    # How far back Wazuh looks for failures when it judges this step.
    memory_us: int = 0


@dataclass(frozen=True)
class Plan:
    machine: str
    # Everything on the machine before the case, by path.
    files: Mapping[str, str]
    # Each segment starts with an empty memory. Each step has its time in the segment.
    segments: tuple[tuple[tuple[int, Step], ...], ...]
    # Written beforehand, so that these accounts are not new to sudo.
    known_sudo: tuple[str, ...]


def plan_case(case: Case) -> list[Plan]:
    """Returns one plan for each machine of the case."""
    try:
        return [_plan_machine(case, machine) for machine in case.machines]
    except ValueError as error:
        raise ValueError(f"case {case.id}: {error}") from None


def file_mode(path: str) -> int:
    name = Path(path).name
    if name.endswith(".lock"):
        return 0o600
    if name.rstrip("-") in {"shadow", "gshadow"}:
        return 0o640
    return 0o440 if path.startswith("/etc/sudoers") else 0o644


def _plan_machine(case: Case, machine: str) -> Plan:
    before = _starting_files() | dict(case.files)
    files = dict(before)
    steps: list[Step] = []
    for number, event in enumerate(case.events):
        if event.machine != machine:
            continue
        try:
            added, files = _steps_of(case, number, event, files)
        except ValueError as error:
            seconds = event.at_us / SECOND_US
            raise ValueError(f"event at {seconds:g} ({event.do}): {error}") from None
        steps += added
    commands = {e.values["account"] for e in case.events if e.do == "command"}
    return Plan(
        machine=machine,
        files=before,
        segments=schedule(sorted(steps, key=lambda step: step.at_us), case.begins),
        known_sudo=tuple(
            f"{_iso(case.begins - timedelta(days=1))} {machine} "
            + _sudo_line(account, "/", "/usr/bin/true")
            for account in sorted(commands - case.new_administrators)
        ),
    )


def schedule(steps: list[Step], begins: datetime) -> tuple[tuple[tuple[int, Step], ...], ...]:
    """Gives every step its time on the real clock, in segments that start with no memory.

    A shortened pause loses whole seconds only, so the times can be moved back exactly.
    Every step looks at all later ones, which is fine for the few hundred steps of a case.
    """
    segments: list[tuple[tuple[int, Step], ...]] = []
    current: list[tuple[int, Step]] = []
    last_attack = None
    for position, step in enumerate(steps):
        judged = [later for later in steps[position:] if later.memory_us]
        remembers = last_attack is not None and any(
            later.at_us - last_attack <= later.memory_us for later in judged
        )
        # The lines of one sign-in stay together. Slow failures of one event may be apart.
        may_split = step.is_failure or step.event != steps[position - 1].event
        if last_attack is not None and judged and not remembers and may_split:
            # On the real clock the next judged step would come too soon after the failures.
            segments.append(tuple(current))
            current, last_attack = [], None
        if current:
            offset, previous = current[-1]
            pause = step.at_us - previous.at_us
            if not remembers:
                pause -= max(pause - SHORT_PAUSE_US, 0) // SECOND_US * SECOND_US
            offset += pause
        else:
            offset = (begins.microsecond + step.at_us) % SECOND_US
        current.append((offset, step))
        # A sign-in after many failures counts as an attack too.
        if step.is_failure or (step.memory_us and remembers):
            last_attack = step.at_us
    return (*segments, tuple(current))


def _starting_files() -> dict[str, str]:
    files = {
        f"/{path.relative_to(STARTING_FILES)}": path.read_text(encoding="utf-8")
        for path in sorted(STARTING_FILES.rglob("*"))
        if path.is_file()
    }
    # The account tools keep the version before the last change.
    copies = {
        f"/etc/{name}-": "".join(files[f"/etc/{name}"].splitlines(keepends=True)[:-1])
        for name in ("group", "gshadow", "passwd", "shadow", "subgid", "subuid")
    }
    return files | copies


def _steps_of(
    case: Case, number: int, event: Event, files: Mapping[str, str]
) -> tuple[list[Step], dict[str, str]]:
    """Returns the steps of an event, and the files as they are after it."""
    if event.do == "file":
        step, text = _file_step(number, event, files)
        left = {path: content for path, content in files.items() if path != step.path}
        return [step], left if text is None else left | {step.path: text}
    lines = _LINES[event.do](case, number, event)
    if event.do != "new-account":
        return lines, dict(files)
    changes = _account_files(event.values, files)
    return lines + _account_steps(number, event.at_us, changes, files), {
        **files,
        **{f"{path}-": files[path] for path in changes},
        **changes,
    }


def _log(
    case: Case, number: int, event: Event, after_us: int, program: str, message: str, **marks: int
) -> Step:
    at_us = event.at_us + after_us
    time = _iso(case.begins + timedelta(microseconds=at_us))
    line = f"{time} {event.machine} {program}: {message}"
    return Step(at_us, number, AUTH_LOG, line, "log", **marks)


def _sign_in(case: Case, number: int, event: Event) -> list[Step]:
    account, method = event.values["account"], event.values["method"]
    program = f"sshd[{_process(case, event, 0)}]"
    port = _number(case.id, number, "port", 32768, 60999)
    key = hashlib.sha256(f"invented key of {account}".encode()).hexdigest()[:43]
    accepted = f"Accepted {method} for {account} from {event.values['from']} port {port} ssh2"
    if method == "publickey":
        accepted += f": ED25519 SHA256:{key}"
    session = "pam_unix(sshd:session): session"
    opened = f"{session} opened for user {account}(uid={_uid(case, account)}) by {account}(uid=0)"
    closed_us = 2_000 + round(event.values["lasts"] * SECOND_US)
    return [
        _log(case, number, event, 0, program, accepted, memory_us=SIGN_IN_MEMORY_US),
        _log(case, number, event, 2_000, program, opened),
        _log(case, number, event, closed_us, program, f"{session} closed for user {account}"),
    ]


def _failed_sign_ins(case: Case, number: int, event: Event) -> list[Step]:
    account, source = event.values["account"], event.values["from"]
    exists = event.values["exists"]
    marks = {"is_failure": True, "memory_us": SIGN_IN_MEMORY_US}
    steps = []
    for attempt in range(event.values["count"]):
        every_us = round(event.values["every"] * SECOND_US)
        start_us = attempt * every_us
        if event.values["uneven"]:
            start_us += _number(case.id, number, f"delay {attempt}", 0, every_us // 2)
        program = f"sshd[{_process(case, event, start_us)}]"
        port = _number(case.id, number, f"port {attempt}", 32768, 60999)
        failure = (
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
            f"rhost={source} " + (f" user={account}" if exists else "")
        )
        who = account if exists else f"invalid user {account}"
        refused = f"Failed password for {who} from {source} port {port} ssh2"
        if not exists:
            unknown = f"Invalid user {account} from {source} port {port}"
            steps.append(_log(case, number, event, start_us, program, unknown, **marks))
        steps += [
            _log(case, number, event, start_us + 2_000, program, failure, **marks),
            _log(case, number, event, start_us + FAILURE_DELAY_US, program, refused, **marks),
        ]
    return steps


def _command(case: Case, number: int, event: Event) -> list[Step]:
    account = event.values["account"]
    directory = event.values["directory"] or ("/root" if account == "root" else f"/home/{account}")
    session = "pam_unix(sudo:session): session"
    opened = f"{session} opened for user root(uid=0) by {account}(uid={_uid(case, account)})"
    closed_us = 500 + round(event.values["lasts"] * SECOND_US)
    line = _sudo_line(account, directory, event.values["command"])
    time = _iso(case.begins + timedelta(microseconds=event.at_us))
    return [
        Step(event.at_us, number, AUTH_LOG, f"{time} {event.machine} {line}", "log"),
        _log(case, number, event, 500, "sudo", opened),
        _log(case, number, event, closed_us, "sudo", f"{session} closed for user root"),
    ]


def _sudo_line(account: str, directory: str, command: str) -> str:
    return f"sudo: {account:>8} : PWD={directory} ; USER=root ; COMMAND={command}"


def _new_account(case: Case, number: int, event: Event) -> list[Step]:
    values = event.values
    program = f"useradd[{_process(case, event, 0)}]"
    group = f"new group: name={values['name']}, GID={values['gid']}"
    user = (
        f"new user: name={values['name']}, UID={values['uid']}, GID={values['gid']}, "
        f"home={values['home']}, shell={values['shell']}, from=none"
    )
    return [
        _log(case, number, event, 0, program, group, memory_us=ACCOUNT_MEMORY_US),
        _log(case, number, event, 300, program, user, memory_us=ACCOUNT_MEMORY_US),
    ]


def _software(case: Case, number: int, event: Event) -> list[Step]:
    """The lines that dpkg writes. Its times have no parts of a second.

    `lasts` is the time before the last line: a package makes its account just before it.
    """
    package = f"{event.values['package']}:amd64"
    new, old = event.values["version"], event.values["old_version"]
    configure = [
        "startup packages configure",
        f"configure {package} {new} <none>",
        f"status unpacked {package} {new}",
        f"status half-configured {package} {new}",
        f"status installed {package} {new}",
    ]
    messages = {
        "install": [
            "startup archives unpack",
            f"install {package} <none> {new}",
            f"status half-installed {package} {new}",
            f"status unpacked {package} {new}",
            *configure,
        ],
        "upgrade": [
            "startup archives unpack",
            f"upgrade {package} {old} {new}",
            f"status half-configured {package} {old}",
            f"status unpacked {package} {old}",
            f"status half-installed {package} {old}",
            f"status unpacked {package} {new}",
            *configure,
        ],
        "remove": [
            "startup packages remove",
            f"status installed {package} {new}",
            f"remove {package} {new} <none>",
            f"status half-configured {package} {new}",
            f"status half-installed {package} {new}",
            f"status config-files {package} {new}",
        ],
    }[event.values["action"]]
    steps = []
    for position, message in enumerate(messages):
        at_us = event.at_us + position * 1_000
        if position == len(messages) - 1:
            at_us += round(event.values["lasts"] * SECOND_US)
        time = case.begins + timedelta(microseconds=at_us)
        steps.append(Step(at_us, number, DPKG_LOG, f"{time:%Y-%m-%d %H:%M:%S} {message}", "log"))
    return steps


_LINES: Mapping[str, Callable[[Case, int, Event], list[Step]]] = {
    "sign-in": _sign_in,
    "failed-sign-ins": _failed_sign_ins,
    "command": _command,
    "new-account": _new_account,
    "software": _software,
}


def _file_step(number: int, event: Event, files: Mapping[str, str]) -> tuple[Step, str | None]:
    path, action = event.values["path"], event.values["action"]
    if (path in files) == (action == "add"):
        raise ValueError(f"{path} {'is already there' if action == 'add' else 'is not there'}")
    if action == "delete":
        return Step(event.at_us, number, path, None, "delete"), None
    if action == "add":
        text = event.values["text"]
        return Step(event.at_us, number, path, text, "replace"), text
    if action == "append":
        text = event.values["text"]
        return Step(event.at_us, number, path, text, "append"), files[path] + text
    old = event.values["old"]
    if not old or files[path].count(old) != 1:
        raise ValueError(f"the old text must be in {path} exactly once")
    text = files[path].replace(old, event.values["new"])
    return Step(event.at_us, number, path, text, "replace"), text


def _account_files(values: Mapping[str, object], files: Mapping[str, str]) -> dict[str, str]:
    """Returns the new content of each file that a new account changes."""
    name, uid, gid = values["name"], values["uid"], values["gid"]
    tables = ("group", "gshadow", "passwd", "shadow", "subgid", "subuid")
    if gone := [table for table in tables if f"/etc/{table}" not in files]:
        raise ValueError(f"/etc/{gone[0]} is not there")
    if any(line.startswith(f"{name}:") for line in files["/etc/passwd"].splitlines()):
        raise ValueError(f"the account {name} is already there")
    added = {
        "/etc/group": f"{name}:x:{gid}:\n",
        "/etc/gshadow": f"{name}:!::\n",
        "/etc/passwd": f"{name}:x:{uid}:{gid}::{values['home']}:{values['shell']}\n",
        "/etc/shadow": f"{name}:!:20400:0:99999:7:::\n",
    }
    if uid >= FIRST_PERSON_ID:
        count = len(files["/etc/subuid"].splitlines())
        range_line = f"{name}:{100_000 + count * 65_536}:65536\n"
        added |= {"/etc/subgid": range_line, "/etc/subuid": range_line}
    return {path: files[path] + line for path, line in added.items()}


def _account_steps(
    number: int, at_us: int, changes: Mapping[str, str], files: Mapping[str, str]
) -> list[Step]:
    """The order of useradd: lock each file, keep a copy, put the new one in place, unlock."""
    steps = []
    for position, (path, text) in enumerate(changes.items()):
        start_us = at_us + 1_000 + position * 4_000
        steps += [
            Step(start_us, number, f"{path}.lock", "4242", "replace"),
            Step(start_us + LOCK_US, number, f"{path}-", files[path], "replace"),
            Step(start_us + LOCK_US + 1_000, number, path, text, "replace"),
            Step(start_us + LOCK_US * 2, number, f"{path}.lock", None, "delete"),
        ]
    return steps


def _uid(case: Case, account: str) -> int:
    created = {e.values["name"]: e.values["uid"] for e in case.events if e.do == "new-account"}
    others = sorted(
        {str(e.values["account"]) for e in case.events if "account" in e.values}
        - ACCOUNT_IDS.keys()
        - created.keys()
    )
    known = ACCOUNT_IDS | dict(zip(others, itertools.count(FIRST_FREE_ID), strict=False))
    return {**known, **created}[account]


def _process(case: Case, event: Event, after_us: int) -> int:
    """Process numbers rise with time, as on a real machine."""
    first = _number(case.id, 0, f"process {event.machine}", 1000, 30000)
    return first + (event.at_us + after_us) * 4 // SECOND_US


def _number(case_id: str, event: int, name: str, lowest: int, highest: int) -> int:
    """An invented number that stays the same in every run."""
    digest = hashlib.sha256(f"{case_id} {event} {name}".encode()).digest()
    return lowest + int.from_bytes(digest[:4]) % (highest - lowest + 1)


def _iso(time: datetime) -> str:
    return time.isoformat(timespec="microseconds")
