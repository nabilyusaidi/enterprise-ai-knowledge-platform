"""Reads the saved Wazuh samples through the connectors of the pack, and maps them."""

import asyncio
import csv
import json
from functools import partial
from pathlib import Path

from knowledge_platform.core import Connector, Document, RawItem, Record, SourceRef
from knowledge_platform.packs.wazuh import PACK
from knowledge_platform.packs.wazuh.file_connector import FileConnector
from knowledge_platform.packs.wazuh.files import read_runbooks

SAMPLES_FOLDER = Path(__file__).parents[1] / "samples" / "wazuh"
SETTINGS = {
    "alerts_instance": "lab",
    "alerts_folder": str(SAMPLES_FOLDER / "alerts"),
    "files_instance": "samples",
    "assets_file": str(SAMPLES_FOLDER / "assets.csv"),
}
SOURCES = {source.source: source for source in PACK.sources}
ALERTS, RUNBOOKS, ASSETS = (SOURCES[name] for name in ("wazuh", "runbooks", "assets"))


def read_alerts(name: str) -> list[dict]:
    return json.loads((SAMPLES_FOLDER / "alerts" / f"{name}.json").read_text(encoding="utf-8"))


def read_assets() -> list[dict[str, str]]:
    with (SAMPLES_FOLDER / "assets.csv").open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file, strict=True))


def connect(
    *, runbooks_folder: str | Path = SAMPLES_FOLDER / "runbooks", **changes: str
) -> dict[str, Connector]:
    """Create the connectors for the samples, by the name of their source.

    The pack has none for the runbooks, because the worker does not read them.
    """
    runbooks = FileConnector(
        source=RUNBOOKS.source,
        instance=SETTINGS["files_instance"],
        read=partial(read_runbooks, Path(runbooks_folder)),
    )
    return {item.source: item for item in (*PACK.connectors(SETTINGS | changes), runbooks)}


async def read_all(
    connector: Connector, cursor: str | None = None
) -> tuple[list[RawItem], list[str], str]:
    """Fetch until there is no more. Return the items, the removed ids and the last cursor."""
    items: list[RawItem] = []
    deleted: list[str] = []
    while True:
        page = await connector.fetch(cursor)
        items += page.items
        deleted += [ref.source_id for ref in page.deleted]
        assert page.cursor is not None
        if not page.has_more:
            return items, deleted, page.cursor
        assert page.cursor != cursor
        cursor = page.cursor


def _map_all(source: str) -> list[Record | Document]:
    items, _, _ = asyncio.run(read_all(connect()[source]))
    return [SOURCES[source].map(item) for item in items]


SITUATIONS = sorted(path.stem for path in (SAMPLES_FOLDER / "alerts").glob("*.json"))
RAW_ALERTS = [alert for name in SITUATIONS for alert in read_alerts(name)]
ALERT_RECORDS: list[Record] = _map_all("wazuh")
RUNBOOK_DOCUMENTS: list[Document] = _map_all("runbooks")
ASSET_RECORDS: list[Record] = _map_all("assets")


def map_alert(alert: dict) -> Record:
    """Map one alert that a test has changed."""
    ref = SourceRef(source="wazuh", instance="lab", source_id=alert["id"])
    return ALERTS.map(RawItem(ref=ref, payload=alert))
