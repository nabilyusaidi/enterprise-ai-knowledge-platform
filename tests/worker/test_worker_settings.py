import logging
import secrets
import sys
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace

import pytest
from attached_errors import text_of_error_and_attached

from knowledge_platform.core import Connector, Document
from knowledge_platform.packs.wazuh import PACK
from knowledge_platform.packs.wazuh.file_connector import FileConnector
from knowledge_platform.worker.settings import (
    WorkerSettings,
    WorkerSettingsError,
    load_worker_settings,
    pack_settings,
)
from knowledge_platform.worker.sources import load_sources

SAMPLES = Path(__file__).parents[2] / "samples" / "wazuh"
WAZUH = {
    "ENABLED_PACKS": "wazuh",
    "PACK_WAZUH__ALERTS_INSTANCE": "lab",
    "PACK_WAZUH__FILES_INSTANCE": "repository",
    "PACK_WAZUH__ALERTS_FOLDER": str(SAMPLES / "alerts"),
    "PACK_WAZUH__ASSETS_FILE": str(SAMPLES / "assets.csv"),
}


def test_every_source_is_checked_once_a_minute_by_default() -> None:
    sources = load_sources(WAZUH)

    assert {item.key: item.interval_seconds for item in sources} == {
        ("wazuh", "lab"): 60,
        ("assets", "repository"): 60,
    }


def test_a_source_can_have_its_own_interval() -> None:
    sources = load_sources(
        WAZUH | {"WORKER_INTERVAL_SECONDS": "30", "WORKER_SOURCE_INTERVALS": "assets=3600"}
    )

    assert {item.key[0]: item.interval_seconds for item in sources} == {
        "wazuh": 30,
        "assets": 3600,
    }


def test_settings_of_the_runbooks_and_the_embedding_server_are_not_used(
    caplog: pytest.LogCaptureFixture,
) -> None:
    old = {
        "PACK_WAZUH__RUNBOOKS_FOLDER": "a folder that is gone",
        "EMBEDDINGS_URL": "not an address",
        "WORKER_SOURCE_INTERVALS": "runbooks=600,assets=3600",
    }

    with caplog.at_level(logging.WARNING):
        sources = load_sources(WAZUH | old)

    assert [(item.key[0], item.interval_seconds) for item in sources] == [
        ("wazuh", 60),
        ("assets", 3600),
    ]
    (line,) = caplog.messages
    assert "WORKER_SOURCE_INTERVALS: the worker does not read runbooks" in line


def test_a_pack_that_connects_a_source_of_documents_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (runbooks,) = [source for source in PACK.sources if source.item_type is Document]

    def connect(_settings: Mapping[str, str]) -> tuple[Connector, ...]:
        return (FileConnector(source=runbooks.source, instance="lab", read=list),)

    pack = PACK.model_copy(update={"name": "papers", "connect": connect})
    monkeypatch.setitem(sys.modules, "knowledge_platform.packs.papers", SimpleNamespace(PACK=pack))

    with pytest.raises(WorkerSettingsError, match=r"does not read documents.*'runbooks'"):
        load_sources({"ENABLED_PACKS": "papers"})


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ENABLED_PACKS", ""),
        ("ENABLED_PACKS", "../secret"),
        ("ENABLED_PACKS", "wazuh,"),
        ("ENABLED_PACKS", "unknown"),
        ("ENABLED_PACKS", "wazuh,wazuh"),
        ("WORKER_INTERVAL_SECONDS", "0"),
        ("WORKER_INTERVAL_SECONDS", "1e3"),
        ("WORKER_SOURCE_INTERVALS", "assets"),
        ("WORKER_SOURCE_INTERVALS", "assets=60,assets=70"),
        ("WORKER_SOURCE_INTERVALS", "tickets=60"),
        ("WORKER_CONCURRENCY", "11"),
        ("WORKER_KEEP_FINISHED_DAYS", "0"),
        ("WORKER_KEEP_FINISHED_DAYS", "366"),
        ("WORKER_KEEP_FINISHED_DAYS", "1.5"),
        ("WORKER_KEEP_FAILED_DAYS", "0"),
        ("WORKER_KEEP_FAILED_DAYS", "731"),
    ],
)
def test_a_wrong_setting_is_named(name: str, value: str) -> None:
    with pytest.raises(WorkerSettingsError, match=name):
        load_sources(WAZUH | {name: value})


def test_a_wrong_value_is_not_repeated() -> None:
    with pytest.raises(WorkerSettingsError) as caught:
        load_worker_settings({"ENABLED_PACKS": "wazuh", "WORKER_CONCURRENCY": "s3cret"})

    assert "s3cret" not in str(caught.value)


def test_names_every_wrong_setting_at_once() -> None:
    with pytest.raises(WorkerSettingsError) as caught:
        load_worker_settings({"WORKER_CONCURRENCY": "11", "WORKER_INTERVAL_SECONDS": "x"})

    assert "ENABLED_PACKS: is missing" in str(caught.value)
    assert "WORKER_CONCURRENCY: Input should be less than or equal to 10" in str(caught.value)
    assert "WORKER_INTERVAL_SECONDS: Value error, must be a whole number" in str(caught.value)


def test_a_missing_setting_does_not_attach_a_password() -> None:
    password = secrets.token_urlsafe(48)

    with pytest.raises(WorkerSettingsError, match="ENABLED_PACKS: is missing") as caught:
        load_worker_settings({"WORKER_SOURCE_INTERVALS": f"assets={password}"})

    assert password not in text_of_error_and_attached(caught.value)


@pytest.mark.parametrize(
    "name",
    [
        "ENABLED_PACKS",
        *(f"WORKER_{field.upper()}" for field in WorkerSettings.model_fields if field != "packs"),
    ],
)
def test_a_password_in_the_wrong_setting_is_not_attached(name: str) -> None:
    password = secrets.token_urlsafe(48)

    with pytest.raises(WorkerSettingsError, match=f"{name}: ") as caught:
        load_worker_settings({"ENABLED_PACKS": "wazuh"} | {name: password})

    assert password not in text_of_error_and_attached(caught.value)


def test_a_missing_pack_setting_is_named() -> None:
    without = {name: value for name, value in WAZUH.items() if "ALERTS_FOLDER" not in name}

    with pytest.raises(WorkerSettingsError, match="alerts_folder"):
        load_sources(without)


def test_a_password_in_the_wrong_pack_setting_is_not_attached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def connect(settings: Mapping[str, str]) -> tuple[Connector, ...]:
        int(settings["port"])
        return ()

    pack = PACK.model_copy(update={"name": "numbers", "connect": connect})
    monkeypatch.setitem(
        sys.modules, "knowledge_platform.packs.numbers", SimpleNamespace(PACK=pack)
    )
    password = secrets.token_urlsafe(48)
    message = (
        r"^Pack settings are not usable\. numbers: ValueError at test_worker_settings\.py:\d+$"
    )

    with pytest.raises(WorkerSettingsError, match=message) as caught:
        load_sources({"ENABLED_PACKS": "numbers", "PACK_NUMBERS__PORT": password})

    assert password not in text_of_error_and_attached(caught.value)
    # The error of the pack is attached by this layer, so it is checked on its own.
    assert caught.value.__context__ is None


def test_a_pack_gets_only_its_own_settings() -> None:
    environment = {"PACK_WAZUH__PORT": "1", "PACK_WAZUH_OLD__PORT": "2", "DATABASE_PORT": "3"}

    assert pack_settings(environment, "wazuh") == {"port": "1"}
    assert pack_settings(environment, "wazuh_old") == {"port": "2"}


def test_failed_jobs_are_kept_longer_than_finished_ones_by_default() -> None:
    settings = load_worker_settings({"ENABLED_PACKS": "wazuh"})

    assert (settings.keep_finished_days, settings.keep_failed_days) == (7, 30)


@pytest.mark.parametrize(
    "days",
    [
        {"WORKER_KEEP_FINISHED_DAYS": "10", "WORKER_KEEP_FAILED_DAYS": "10"},
        # More than the default for failed jobs.
        {"WORKER_KEEP_FINISHED_DAYS": "60"},
    ],
)
def test_failed_jobs_cannot_be_kept_shorter_than_finished_ones(days: dict[str, str]) -> None:
    with pytest.raises(WorkerSettingsError, match="WORKER_KEEP_FAILED_DAYS: .*more than"):
        load_worker_settings({"ENABLED_PACKS": "wazuh"} | days)
