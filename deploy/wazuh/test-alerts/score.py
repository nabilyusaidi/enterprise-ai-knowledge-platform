"""Scores the verdicts that the rules suggest against the agreed ones.

Usage: uv run python deploy/wazuh/test-alerts/score.py <folder with cases>
       uv run python deploy/wazuh/test-alerts/score.py <folder with cases> --evidence

Each case is investigated on its own, in memory, without Wazuh. The agreed verdicts are read only
after every case has one from the rules. The exit code is 1 when the score misses the limit
or the folder has no cases.
"""

import argparse
import asyncio
import json
import sys
import tomllib
from collections.abc import Iterable, Mapping
from datetime import timedelta
from pathlib import Path
from typing import NamedTuple

# The search in memory that the tests use, so that both follow the same rules.
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))

from fake_retriever import FakeRetriever

from knowledge_platform.agent import investigate
from knowledge_platform.core import (
    Checklist,
    DataAge,
    Investigation,
    RawItem,
    Record,
    SourceRef,
)
from knowledge_platform.packs.wazuh import alert_checklist, read_surroundings
from knowledge_platform.packs.wazuh.checklist import NEEDS_A_PERSON, NOISE, REAL
from knowledge_platform.packs.wazuh.mapping import ACCESS_LABEL, ALERT_FIELDS, ALERTS

INSTANCE = "lab"
VERDICTS = {"real": REAL, "noise": NOISE, "needs a person": NEEDS_A_PERSON}
LEAST_RIGHT_PERCENT = 80
# The time range after an alert lasts 60 minutes, and must be over.
STAND_IN_WAIT = timedelta(minutes=61)
STAND_IN_NOTE = (
    "The age of the data is a stand-in: each case is looked at 61 minutes after its last alert,"
    " as if newer alerts had just arrived."
)


class Case(NamedTuple):
    """One case without its agreed verdict. `records` are oldest first."""

    name: str
    start: Record
    records: tuple[Record, ...]


def read_checklist(folder: Path) -> Checklist:
    """The checklist with the facts that belong to the cases in this folder."""
    place = folder.resolve().parent
    return alert_checklist(read_surroundings(place / "assets.csv", place / "surroundings.toml"))


def read_cases(folder: Path) -> list[Case]:
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    return [
        make_case(name, read_alerts(folder, name), entry["start_alert_id"])
        for name, entry in index.items()
    ]


def read_alerts(folder: Path, name: str) -> list[dict]:
    return json.loads((folder / "alerts" / f"{name}.json").read_text(encoding="utf-8"))


def make_case(name: str, alerts: Iterable[Mapping], start_id: str) -> Case:
    records = sorted((_map(alert) for alert in alerts), key=_order)
    start = next(record for record in records if record.ref.source_id == start_id)
    return Case(name=name, start=start, records=tuple(records))


def _map(alert: Mapping) -> Record:
    ref = SourceRef(source=ALERTS.source, instance=INSTANCE, source_id=alert["id"])
    return ALERTS.map(RawItem(ref=ref, payload=alert))


def _order(record: Record) -> tuple:
    # A shorter id is the lower number.
    return record.occurred_at, len(record.ref.source_id), record.ref.source_id


def stand_in_age(case: Case) -> DataAge:
    checked_at = case.records[-1].occurred_at + STAND_IN_WAIT
    return DataAge(checked_at=checked_at, newest_visible=checked_at, newest_in_place=checked_at)


def investigate_case(case: Case, checklist: Checklist) -> Investigation:
    age = stand_in_age(case)
    return asyncio.run(
        investigate(
            case.start,
            checklist,
            FakeRetriever(ALERT_FIELDS, case.records),
            frozenset({ACCESS_LABEL}),
            checked_at=age.checked_at,
            data_age=age,
        )
    )


def read_agreed(folder: Path) -> dict[str, str]:
    cases = tomllib.loads((folder / "cases.toml").read_text(encoding="utf-8"))["case"]
    return {case["id"]: VERDICTS[case["verdict"]] for case in cases}


def _describe(name: str, found: Investigation, agreed: str) -> str:
    rules = ", ".join(item.rule for item in found.proofs) or "-"
    line = f"{'ok  ' if found.verdict == agreed else 'MISS'} {name}  {found.verdict:<14}  "
    line += f"agreed: {agreed:<14}  rules: {rules}"
    return line + "".join(f"\n       missing: {text}" for text in found.missing)


def _evidence(case: Case, found: Investigation) -> str:
    records = {record.ref: record for record in case.records}
    lines = []
    for item in found.proofs:
        lines.append(f"       {item.rule}: {item.proof.reason}")
        if item.proof.checks:
            lines.append(f"         checks: {', '.join(item.proof.checks)}")
        for citation in item.proof.citations:
            record = records[citation.ref]
            lines.append(
                f"         alert {citation.ref.source_id}, rule {record.fields['rule_id']},"
                f" {record.occurred_at:%Y-%m-%d %H:%M:%S}"
            )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Score the suggested verdicts.")
    parser.add_argument("folder", type=Path, help="a folder with cases")
    parser.add_argument("--evidence", action="store_true", help="also show the cited alerts")
    arguments = parser.parse_args()
    checklist = read_checklist(arguments.folder)
    cases = read_cases(arguments.folder)
    if not cases:
        sys.stderr.write("The folder has no cases, so there is no score.\n")
        return 1
    found = {case.name: investigate_case(case, checklist) for case in cases}
    agreed = read_agreed(arguments.folder)

    lines = [STAND_IN_NOTE, ""]
    for case in cases:
        lines.append(_describe(case.name, found[case.name], agreed[case.name]))
        if arguments.evidence and found[case.name].proofs:
            lines.append(_evidence(case, found[case.name]))
    right = sum(found[name].verdict == agreed[name] for name in found)
    attacks = [name for name in found if agreed[name] == REAL]
    dismissed = [name for name in attacks if found[name].verdict == NOISE]
    lines += [
        "",
        f"Right: {right} of {len(found)}",
        f"Real attacks called noise: {len(dismissed)} of {len(attacks)}",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    enough = right * 100 >= LEAST_RIGHT_PERCENT * len(found)
    return 0 if enough and not dismissed else 1


if __name__ == "__main__":
    sys.exit(main())
