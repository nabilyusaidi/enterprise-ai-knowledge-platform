"""The Wazuh pack: security alerts, with the runbooks and the asset list that explain them."""

from collections.abc import Mapping
from functools import partial
from pathlib import Path

from knowledge_platform.core import Connector, Pack
from knowledge_platform.packs.wazuh.alert_search import AlertSearch
from knowledge_platform.packs.wazuh.checklist import alert_checklist
from knowledge_platform.packs.wazuh.file_connector import FileConnector
from knowledge_platform.packs.wazuh.files import read_alerts, read_assets
from knowledge_platform.packs.wazuh.indexer import (
    Indexer,
    IndexerSettings,
    IndexerSettingsError,
    LoginRefusedError,
    WazuhLogin,
    load_indexer_settings,
)
from knowledge_platform.packs.wazuh.mapping import ALERTS, ASSETS, RUNBOOKS
from knowledge_platform.packs.wazuh.runbook_settings import (
    RunbookSettings,
    RunbookSettingsError,
    load_runbook_settings,
)
from knowledge_platform.packs.wazuh.surroundings import Surroundings
from knowledge_platform.packs.wazuh.surroundings_file import read_surroundings

__all__ = [
    "PACK",
    "AlertSearch",
    "Indexer",
    "IndexerSettings",
    "IndexerSettingsError",
    "LoginRefusedError",
    "RunbookSettings",
    "RunbookSettingsError",
    "Surroundings",
    "WazuhLogin",
    "alert_checklist",
    "load_indexer_settings",
    "load_runbook_settings",
    "read_surroundings",
]


def _connect(settings: Mapping[str, str]) -> tuple[Connector, ...]:
    """Read everything from files, until the live connector is built.

    `alerts_instance` names the Wazuh server that the alerts came from, and `files_instance` the
    place that the asset list came from.
    """
    alerts_instance = _setting(settings, "alerts_instance")
    files_instance = _setting(settings, "files_instance")
    return (
        FileConnector(
            source=ALERTS.source,
            instance=alerts_instance,
            read=partial(read_alerts, Path(_setting(settings, "alerts_folder"))),
        ),
        FileConnector(
            source=ASSETS.source,
            instance=files_instance,
            read=partial(read_assets, Path(_setting(settings, "assets_file"))),
        ),
    )


def _setting(settings: Mapping[str, str], name: str) -> str:
    value = settings[name]
    if not value.strip():
        # Counts as missing, because an empty path would mean the current folder.
        raise KeyError(name)
    return value


PACK = Pack(
    name="wazuh",
    description="Security alerts from Wazuh, with runbooks and a list of machines and accounts",
    sources=(ALERTS, RUNBOOKS, ASSETS),
    question_instructions=(
        "The records are security alerts from Wazuh, and the machines and accounts they are about."
        " The documents are runbooks that say how to handle each kind of alert."
    ),
    connect=_connect,
)
