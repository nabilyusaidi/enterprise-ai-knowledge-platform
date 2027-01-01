"""Checks how the file connectors of the Wazuh pack report changes and problems."""

import asyncio
import json
import os
import shutil
import time
from pathlib import Path

import pytest
from wazuh_samples import SAMPLES_FOLDER, SETTINGS, connect, read_all

from knowledge_platform.core import (
    Connector,
    ConnectorError,
    PackRegistry,
    PackSettingsError,
    TemporaryConnectorError,
)
from knowledge_platform.packs.wazuh import PACK, file_connector, files
from knowledge_platform.packs.wazuh.file_connector import FileConnector, FileItem

pytestmark = pytest.mark.anyio

SECRET = "hunter2"  # noqa: S105


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """A copy of the samples that a test may change, without the test alerts."""
    without_test_alerts = shutil.ignore_patterns("test-alerts")
    return Path(shutil.copytree(SAMPLES_FOLDER, tmp_path / "wazuh", ignore=without_test_alerts))


def connector_in(folder: Path, source: str) -> Connector:
    return connect(
        alerts_folder=str(folder / "alerts"),
        runbooks_folder=str(folder / "runbooks"),
        assets_file=str(folder / "assets.csv"),
    )[source]


def numbered(ids: range, content: str = "same") -> list[FileItem]:
    return [FileItem(source_id=str(i), where=f"item {i}", content={"value": content}) for i in ids]


def test_the_pack_can_be_enabled() -> None:
    registry = PackRegistry(packs=(PACK,))

    assert [registry.source(name).source for name in ("wazuh", "runbooks", "assets")]


@pytest.mark.parametrize("name", SETTINGS)
def test_a_missing_or_empty_setting_is_refused(name: str) -> None:
    with pytest.raises(PackSettingsError):
        PACK.connectors({key: value for key, value in SETTINGS.items() if key != name})
    with pytest.raises(PackSettingsError):
        PACK.connectors(SETTINGS | {name: " "})


@pytest.mark.parametrize(("source", "count"), [("wazuh", 110), ("runbooks", 8), ("assets", 7)])
async def test_a_second_fetch_returns_nothing(source: str, count: int) -> None:
    connector = connect()[source]
    items, deleted, cursor = await read_all(connector)
    assert (len(items), deleted) == (count, [])

    page = await connector.fetch(cursor)

    assert (page.items, page.deleted, page.cursor, page.has_more) == ((), (), cursor, False)


async def test_a_changed_runbook_is_returned_again(folder: Path) -> None:
    connector = connector_in(folder, "runbooks")
    _, _, cursor = await read_all(connector)
    path = folder / "runbooks" / "new-service.md"
    path.write_text(path.read_text(encoding="utf-8") + "\nMore.\n", encoding="utf-8")

    items, deleted, cursor = await read_all(connector, cursor)

    assert ([item.ref.source_id for item in items], deleted) == (["new-service.md"], [])
    assert items[0].payload["text"].endswith("\nMore.\n")
    assert await read_all(connector, cursor) == ([], [], cursor)


async def test_a_removed_runbook_is_listed_once(folder: Path) -> None:
    connector = connector_in(folder, "runbooks")
    _, _, cursor = await read_all(connector)
    (folder / "runbooks" / "new-service.md").unlink()

    items, deleted, cursor = await read_all(connector, cursor)

    assert (items, deleted) == ([], ["new-service.md"])
    assert await read_all(connector, cursor) == ([], [], cursor)


async def test_new_dates_and_line_endings_are_not_a_change(folder: Path) -> None:
    connector = connector_in(folder, "runbooks")
    _, _, cursor = await read_all(connector)
    for path in (folder / "runbooks").iterdir():
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        os.utime(path, (1_000_000_000, 1_000_000_000))

    assert await read_all(connector, cursor) == ([], [], cursor)


async def test_a_changed_and_a_removed_asset_are_found(folder: Path) -> None:
    connector = connector_in(folder, "assets")
    _, _, cursor = await read_all(connector)
    path = folder / "assets.csv"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    assert lines[1].startswith("machine,db-01,")
    assert lines[2].startswith("machine,web-01,")
    lines[1] = lines[1].replace("high", "low")
    path.write_text("".join(lines[:2] + lines[3:]), encoding="utf-8")

    items, deleted, _ = await read_all(connector, cursor)

    assert [item.ref.source_id for item in items] == ["machine:db-01"]
    assert deleted == ["machine:web-01"]


async def test_changes_are_split_into_pages_without_loss() -> None:
    current = numbered(range(7))
    connector = FileConnector(source="s", instance="i", read=lambda: current, page_size=3)
    sizes, cursor, more = [], None, True
    while more:
        page = await connector.fetch(cursor)
        sizes.append(len(page.items))
        cursor, more = page.cursor, page.has_more
    assert sizes == [3, 3, 1]

    # 0 to 4 are removed, 5 and 6 changed, and 7 to 9 are new.
    current = numbered(range(5, 10), content="other")
    seen: list[str] = []
    more = True
    while more:
        page = await connector.fetch(cursor)
        assert len(page.items) + len(page.deleted) <= 3
        seen += [ref.source_id for ref in page.deleted]
        seen += [item.ref.source_id for item in page.items]
        cursor, more = page.cursor, page.has_more

    assert seen == [str(i) for i in range(10)]


@pytest.mark.parametrize("source", ["wazuh", "runbooks", "assets"])
async def test_a_missing_place_is_an_error(folder: Path, source: str) -> None:
    connector = connector_in(folder, source)
    _, _, cursor = await read_all(connector)
    shutil.rmtree(folder)

    for start in (None, cursor):
        with pytest.raises(ConnectorError, match="cannot be read"):
            await connector.fetch(start)


@pytest.mark.parametrize("source", ["wazuh", "runbooks", "assets"])
async def test_an_empty_place_never_means_everything_was_removed(
    folder: Path, source: str
) -> None:
    connector = connector_in(folder, source)
    _, _, cursor = await read_all(connector)
    for path in [*(folder / "alerts").iterdir(), *(folder / "runbooks").iterdir()]:
        path.unlink()
    (folder / "assets.csv").write_text("type,name,address,importance,description\n")

    with pytest.raises(ConnectorError):
        await connector.fetch(cursor)


ALERT = {"id": "1", "note": SECRET}


@pytest.mark.parametrize(
    "content",
    [
        f'[{{"id": "1", "note": "{SECRET}"',
        f'{{"id": "1", "note": "{SECRET}"}}',
        f'["{SECRET}"]',
        f'[{{"note": "{SECRET}"}}]',
        json.dumps([ALERT | {"id": 1}]),
        json.dumps([ALERT | {"id": " "}]),
        json.dumps([ALERT, ALERT]),
        json.dumps([ALERT | {"id": SECRET * 100}]),
        f'[{{"id": "1", "note": "{SECRET}", "x": NaN}}]',
        f'[{{"id": "1", "note": "{SECRET}", "x": 1e999}}]',
        f'[{{"id": "1", "note": "{SECRET}", "x": {"[" * 40}{"]" * 40}}}]',
        "[" * 200_000,
        "[]",
    ],
    ids=[
        "cut off",
        "not a list",
        "not an object",
        "no id",
        "id is a number",
        "blank id",
        "same id twice",
        "long id",
        "NaN",
        "infinite",
        "deep",
        "very deep",
        "no alerts",
    ],
)
async def test_a_broken_alert_file_is_an_error_without_its_content(
    tmp_path: Path, content: str
) -> None:
    (tmp_path / "a.json").write_text(content, encoding="utf-8")
    connector = connect(alerts_folder=str(tmp_path))["wazuh"]

    with pytest.raises(ConnectorError) as caught:
        await connector.fetch(None)

    assert SECRET not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__ or caught.value.__context__ is None


HEADER = "type,name,address,importance,description\n"


@pytest.mark.parametrize(
    "content",
    [
        "",
        f"type,name\nmachine,{SECRET}\n",
        f"{HEADER.strip()},hours\nmachine,{SECRET},,high,a,\n",
        f"{HEADER}machine,{SECRET}\n",
        f"{HEADER}machine,{SECRET},,high,a,b\n",
        f'{HEADER}machine,"{SECRET}',
        f"{HEADER}machine,{SECRET},,high,a\nmachine,{SECRET},,low,b\n",
    ],
    ids=[
        "empty",
        "columns",
        "some facts",
        "too few",
        "too many",
        "open quote",
        "same asset twice",
    ],
)
async def test_a_broken_asset_list_is_an_error_without_its_content(
    tmp_path: Path, content: str
) -> None:
    path = tmp_path / "assets.csv"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ConnectorError) as caught:
        await connect(assets_file=str(path))["assets"].fetch(None)

    assert SECRET not in str(caught.value)


async def test_an_asset_list_without_the_facts_still_loads(tmp_path: Path) -> None:
    path = tmp_path / "assets.csv"
    path.write_text(f"{HEADER}machine,web-01,,high,a\n", encoding="utf-8")

    page = await connect(assets_file=str(path))["assets"].fetch(None)

    assert [item.ref.source_id for item in page.items] == ["machine:web-01"]


@pytest.mark.parametrize("source", ["wazuh", "runbooks", "assets"])
async def test_a_file_that_is_not_utf_8_is_an_error(folder: Path, source: str) -> None:
    for name in ("alerts/changed-file.json", "runbooks/new-service.md", "assets.csv"):
        (folder / name).write_bytes(b"\xff\xfe")

    with pytest.raises(ConnectorError, match="is not UTF-8 text"):
        await connector_in(folder, source).fetch(None)


async def test_an_unreadable_file_is_an_error(folder: Path) -> None:
    (folder / "runbooks" / "a-folder.md").mkdir()

    with pytest.raises(ConnectorError, match=r"a-folder\.md.: cannot be read"):
        await connector_in(folder, "runbooks").fetch(None)


# One file of each source, so that every way of reading is covered.
ONE_FILE = {
    "wazuh": "alerts/changed-file.json",
    "runbooks": "runbooks/new-service.md",
    "assets": "assets.csv",
}


@pytest.mark.parametrize(("source", "name"), ONE_FILE.items())
async def test_a_link_is_refused(folder: Path, tmp_path: Path, source: str, name: str) -> None:
    path = folder / name
    outside = path.rename(tmp_path / "outside")
    path.symlink_to(outside)

    with pytest.raises(ConnectorError, match="cannot be read"):
        await connector_in(folder, source).fetch(None)


@pytest.mark.parametrize(("source", "name"), ONE_FILE.items())
async def test_a_pipe_is_refused_without_waiting(folder: Path, source: str, name: str) -> None:
    path = folder / name
    path.unlink()
    os.mkfifo(path)
    connector = connector_in(folder, source)
    read = asyncio.create_task(connector.fetch(None))
    done, _ = await asyncio.wait({read}, timeout=2)
    if not done:
        # Lets the waiting thread go, or the test run would never end.
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))

    with pytest.raises(ConnectorError, match="is not a regular file"):
        await read
    assert done


@pytest.mark.parametrize(("source", "name"), ONE_FILE.items())
async def test_a_byte_order_mark_is_not_a_change(folder: Path, source: str, name: str) -> None:
    connector = connector_in(folder, source)
    _, _, cursor = await read_all(connector)
    path = folder / name
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())

    assert await read_all(connector, cursor) == ([], [], cursor)


@pytest.mark.parametrize("source", ["wazuh", "runbooks"])
async def test_files_that_are_too_large_together_are_an_error(
    folder: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    paths = list((folder / ONE_FILE[source]).parent.iterdir())
    monkeypatch.setattr(files, "MAX_FILE_BYTES", max(path.stat().st_size for path in paths))

    with pytest.raises(ConnectorError, match="larger than .* bytes together"):
        await connector_in(folder, source).fetch(None)


async def test_a_file_name_cannot_forge_a_line_in_a_log(tmp_path: Path) -> None:
    (tmp_path / "a\nforged line.md").write_bytes(b"\xff")

    with pytest.raises(ConnectorError) as caught:
        await connect(runbooks_folder=str(tmp_path))["runbooks"].fetch(None)

    assert "\n" not in str(caught.value)


@pytest.mark.parametrize("name", ["alerts_instance", "files_instance"])
def test_an_instance_name_that_is_too_long_is_refused_at_the_start(name: str) -> None:
    with pytest.raises(PackSettingsError):
        PACK.connectors(SETTINGS | {name: "a" * 64})


@pytest.mark.parametrize("name", SETTINGS)
def test_the_error_names_an_empty_setting(name: str) -> None:
    with pytest.raises(PackSettingsError, match=name):
        PACK.connectors(SETTINGS | {name: " "})


async def test_a_very_large_file_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(files, "MAX_FILE_BYTES", 100)

    with pytest.raises(ConnectorError, match="is larger than 100 bytes"):
        await connect()["assets"].fetch(None)


async def test_too_many_items_are_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(file_connector, "MAX_ITEMS", 5)

    with pytest.raises(ConnectorError, match="more than 5 items"):
        await connect()["runbooks"].fetch(None)


@pytest.mark.parametrize(
    "cursor",
    [
        SECRET,
        "",
        "[]",
        '{"version": 1}',
        f'{{"version": 2, "items": {{"{SECRET}": "a"}}}}',
        f'{{"version": 1, "items": {{"{SECRET}": 1}}}}',
        '{"version": 1, "items": {" ": "a"}}',
    ],
)
async def test_a_damaged_cursor_is_an_error_that_does_not_show_it(cursor: str) -> None:
    with pytest.raises(ConnectorError, match="the saved position cannot be read") as caught:
        await connect()["runbooks"].fetch(cursor)

    assert SECRET not in str(caught.value)


async def test_slow_reading_ends_in_an_error_that_allows_a_retry() -> None:
    def read_slowly() -> list[FileItem]:
        time.sleep(0.3)
        return numbered(range(1))

    connector = FileConnector(source="s", instance="i", read=read_slowly, read_timeout=0.05)

    with pytest.raises(TemporaryConnectorError):
        await connector.fetch(None)


def test_file_content_is_left_out_of_repr() -> None:
    assert SECRET not in repr(FileItem(source_id="1", where="a", content={"note": SECRET}))
