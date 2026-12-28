"""Reads the saved Wazuh samples and maps them to records and documents."""

import csv
import json
from pathlib import Path

from wazuh_mapping import ALERTS, ASSETS, RUNBOOKS

from knowledge_platform.core import Document, RawItem, Record, SourceRef

SAMPLES_FOLDER = Path(__file__).parents[1] / "samples" / "wazuh"
# Stands in for the date that a connector will read from the source.
RUNBOOK_DATE = "2026-12-27T09:00:00+08:00"


def read_alerts(name: str) -> list[dict]:
    return json.loads((SAMPLES_FOLDER / "alerts" / f"{name}.json").read_text(encoding="utf-8"))


def read_assets() -> list[dict[str, str]]:
    with (SAMPLES_FOLDER / "assets.csv").open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file, strict=True))


SITUATIONS = sorted(path.stem for path in (SAMPLES_FOLDER / "alerts").glob("*.json"))
RAW_ALERTS = [alert for name in SITUATIONS for alert in read_alerts(name)]


def map_alert(alert: dict) -> Record:
    ref = SourceRef(source="wazuh", instance="lab", source_id=alert["id"])
    return ALERTS.map(RawItem(ref=ref, payload=alert))


def map_runbook(path: Path) -> Document:
    ref = SourceRef(source="runbooks", instance="samples", source_id=path.name)
    payload = {"text": path.read_text(encoding="utf-8"), "updated_at": RUNBOOK_DATE}
    return RUNBOOKS.map(RawItem(ref=ref, payload=payload))


def map_asset(row: dict[str, str]) -> Record:
    ref = SourceRef(source="assets", instance="samples", source_id=f"{row['type']}:{row['name']}")
    return ASSETS.map(RawItem(ref=ref, payload=row))
