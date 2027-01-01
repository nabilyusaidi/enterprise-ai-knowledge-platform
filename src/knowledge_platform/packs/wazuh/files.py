"""Reads alerts, runbooks and the asset list from files.

Every problem with a file is a ConnectorError that names the file but shows none of its content.
"""

import csv
import io
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

from knowledge_platform.core import ConnectorError
from knowledge_platform.packs.wazuh.file_connector import FileItem

MAX_FILE_BYTES = 20_000_000
_ASSET_COLUMNS = ("type", "name", "address", "importance", "description")
# An older list does not have these.
_FACT_COLUMNS = ("usual_sources", "machines", "administrator_on", "hours")


def read_alerts(folder: Path) -> list[FileItem]:
    """Read every alert from the JSON files in the folder. Each file holds a list of alerts."""
    return [item for path in _files_in(folder, ".json") for item in _alerts_in(path)]


def read_runbooks(folder: Path) -> list[FileItem]:
    """Read every Markdown file in the folder. The file name is the id."""
    return [_runbook_in(path) for path in _files_in(folder, ".md")]


def read_assets(path: Path) -> list[FileItem]:
    """Read every row of the CSV file."""
    text, _ = read_text(path)
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    try:
        allowed = (_ASSET_COLUMNS, _ASSET_COLUMNS + _FACT_COLUMNS)
        if tuple(reader.fieldnames or ()) not in allowed:
            raise ConnectorError(
                f"{path.name!r}: the columns must be {', '.join(_ASSET_COLUMNS)}, and then all or"
                f" none of {', '.join(_FACT_COLUMNS)}"
            )
        rows = list(reader)
    except csv.Error:
        raise ConnectorError(f"{path.name!r}: is not valid CSV") from None
    items = []
    for number, row in enumerate(rows, start=1):
        # The reader puts extra values under None, and fills missing ones with None.
        if None in row or None in row.values():
            raise ConnectorError(f"{path.name!r}, row {number}: has the wrong number of values")
        items.append(
            FileItem(
                source_id=f"{row['type']}:{row['name']}",
                where=f"{path.name!r}, row {number}",
                content=row,
            )
        )
    return items


def _alerts_in(path: Path) -> list[FileItem]:
    text, _ = read_text(path)
    try:
        alerts = json.loads(text, parse_constant=_refuse_constant)
    except ValueError, RecursionError:
        raise ConnectorError(f"{path.name!r}: is not valid JSON") from None
    if not isinstance(alerts, list):
        raise ConnectorError(f"{path.name!r}: must hold a list of alerts")
    items = []
    for number, alert in enumerate(alerts, start=1):
        where = f"{path.name!r}, alert {number}"
        if not isinstance(alert, dict) or not isinstance(alert.get("id"), str):
            raise ConnectorError(f"{where}: must be an object with a text id")
        items.append(FileItem(source_id=alert["id"], where=where, content=alert))
    return items


def _runbook_in(path: Path) -> FileItem:
    text, changed_at = read_text(path)
    return FileItem(
        source_id=path.name,
        where=path.name,
        # Git may write other line endings on another machine, which is not a change.
        content={"text": text.replace("\r\n", "\n")},
        # A fresh copy of the files gets new dates, so a new date alone is not a change either.
        extra={"updated_at": changed_at.isoformat()},
    )


def _files_in(folder: Path, suffix: str) -> list[Path]:
    try:
        paths = sorted(path for path in folder.iterdir() if path.suffix == suffix)
        size = sum(path.lstat().st_size for path in paths)
    except OSError as error:
        raise ConnectorError(f"{folder.name!r}: {_reason(error)}") from None
    if not paths:
        raise ConnectorError(f"{folder.name!r}: the folder has no {suffix} files")
    if size > MAX_FILE_BYTES:
        # All of them are held in memory at the same time.
        raise ConnectorError(
            f"{folder.name!r}: the files are larger than {MAX_FILE_BYTES} bytes together"
        )
    return paths


def read_text(path: Path) -> tuple[str, datetime]:
    """Return the text of a file and when the file was last changed."""
    try:
        with open(path, "rb", opener=_open_without_waiting) as file:
            status = os.fstat(file.fileno())
            if not stat.S_ISREG(status.st_mode):
                raise ConnectorError(f"{path.name!r}: is not a regular file")
            content = file.read(MAX_FILE_BYTES + 1)
            changed_at = datetime.fromtimestamp(status.st_mtime, UTC)
    except OSError as error:
        raise ConnectorError(f"{path.name!r}: {_reason(error)}") from None
    if len(content) > MAX_FILE_BYTES:
        raise ConnectorError(f"{path.name!r}: is larger than {MAX_FILE_BYTES} bytes")
    try:
        # Some Windows programs put a byte order mark at the start.
        return content.decode("utf-8-sig"), changed_at
    except UnicodeDecodeError:
        raise ConnectorError(f"{path.name!r}: is not UTF-8 text") from None


def _open_without_waiting(path: str, flags: int) -> int:
    """Refuse links, which can lead out of the folder, and never wait for a pipe."""
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _reason(error: OSError) -> str:
    return f"cannot be read ({error.strerror or type(error).__name__})"


def _refuse_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")
