"""Invented alerts, and a run of the engine over them as if they had just arrived."""

import asyncio
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import NamedTuple

from fake_retriever import FakeRetriever
from wazuh_samples import SAMPLES_FOLDER, map_alert

from knowledge_platform.agent import investigate
from knowledge_platform.core import CaseFile, DataAge, Investigation, Proof, Record
from knowledge_platform.packs.wazuh import alert_checklist, read_surroundings
from knowledge_platform.packs.wazuh.mapping import ACCESS_LABEL, ALERT_FIELDS

_FOLDER = SAMPLES_FOLDER / "test-alerts"
SURROUNDINGS = read_surroundings(_FOLDER / "assets.csv", _FOLDER / "surroundings.toml")
CHECKLIST = alert_checklist(SURROUNDINGS)

MAIL, FILES, BUILD = "mail-01", "files-02", "build-01"
SCANNER, WS_TOMAS, WS_INES = "10.20.30.25", "10.20.30.51", "10.20.30.52"
OUTSIDE = "203.0.113.19"
NOON = datetime(2026, 10, 6, 12, 0, tzinfo=UTC)
TEXT_CHANGE = ("size", "mtime", "md5", "sha1", "sha256")

_numbers = count(1)


class Suggestion(NamedTuple):
    verdict: str
    rule: str | None
    proof: Proof | None
    missing: tuple[str, ...] = ()


def after(moment: datetime, seconds: float) -> datetime:
    return moment + timedelta(seconds=seconds)


def alert(
    rule: str, moment: datetime, machine: str, *, log: str = "", level: int = 5, **parts: dict
) -> Record:
    return map_alert(
        {
            "id": f"1.{next(_numbers)}",
            "timestamp": moment.isoformat(),
            "rule": {
                "id": rule,
                "level": level,
                "groups": ["test"],
                "description": f"Rule {rule}",
            },
            "agent": {"name": machine},
            "full_log": log,
            **parts,
        }
    )


def failures(  # noqa: PLR0913
    moment: datetime, machine: str, source: str, account: str, number: int, *, exists: bool = True
) -> list[Record]:
    rule, key = ("5760", "dstuser") if exists else ("5710", "srcuser")
    text = "Failed password for" if exists else "Invalid user"
    return [
        alert(
            rule,
            after(moment, second),
            machine,
            log=f"{machine} sshd[1]: {text} {account} from {source} port 1",
            data={"srcip": source, key: account},
        )
        for second in range(number)
    ]


def sign_in(
    moment: datetime, machine: str, source: str, account: str, *, rule: str = "5715"
) -> Record:
    return alert(rule, moment, machine, data={"srcip": source, "dstuser": account})


def command(moment: datetime, machine: str, person: str, text: str) -> Record:
    data = {"srcuser": person, "dstuser": "root", "command": text}
    return alert("5402", moment, machine, data=data)


def new_account(
    moment: datetime, machine: str, name: str, *, log: str | None = None, **values: object
) -> Record:
    parts = {
        "uid": 116,
        "gid": 121,
        "home": "/var/lib/x",
        "login_shell": "/usr/sbin/nologin",
    } | values
    line = (
        f"{machine} useradd[7]: new user: name={name}, UID={parts['uid']}, GID={parts['gid']},"
        f" home={parts['home']}, shell={parts['login_shell']}, from=none"
    )
    return alert("5902", moment, machine, log=log or line, data={"dstuser": name})


def installed(moment: datetime, machine: str, package: str) -> Record:
    line = f"2026-10-06 12:00:00 status installed {package}:amd64 1.0-1"
    return alert("2902", moment, machine, log=line)


def file_alert(  # noqa: PLR0913
    moment: datetime,
    machine: str,
    path: str,
    diff: str | None = None,
    *,
    rule: str = "550",
    attributes: tuple[str, ...] = TEXT_CHANGE,
) -> Record:
    parts = {"path": path, "changed_attributes": list(attributes)}
    return alert(rule, moment, machine, syscheck=parts | ({"diff": diff} if diff else {}))


def investigate_alerts(
    record: Record, alerts: Iterable[Record], *, checked_at: datetime | None = None
) -> Investigation:
    """Investigate one of these alerts, as if newer alerts had just arrived."""
    records = sorted({item.ref: item for item in (*alerts, record)}.values(), key=_moment)
    newest = max(after(records[-1].occurred_at, 1), record.occurred_at + timedelta(hours=1))
    now = checked_at or newest
    return asyncio.run(
        investigate(
            record,
            CHECKLIST,
            FakeRetriever(ALERT_FIELDS, records),
            frozenset({ACCESS_LABEL}),
            checked_at=now,
            data_age=DataAge(checked_at=now, newest_visible=now, newest_in_place=now),
        )
    )


def run_checks(
    record: Record, alerts: Iterable[Record], *, checked_at: datetime | None = None
) -> CaseFile:
    """What the rules get to see."""
    found = investigate_alerts(record, alerts, checked_at=checked_at)
    return CaseFile(record=record, results=found.results)


def suggest(record: Record, alerts: Iterable[Record] = ()) -> Suggestion:
    """The verdict with the first rule that was met, or with the first block that stopped noise."""
    found = investigate_alerts(record, alerts)
    if found.proofs:
        first = found.proofs[0]
        return Suggestion(found.verdict, first.rule, first.proof)
    case = CaseFile(record=record, results=found.results)
    rules = CHECKLIST.rules
    assert rules is not None
    for block in rules.blocks:
        if proof := block.judge(case):
            return Suggestion(found.verdict, block.name, proof, found.missing)
    return Suggestion(found.verdict, None, None, found.missing)


def _moment(record: Record) -> datetime:
    return record.occurred_at
