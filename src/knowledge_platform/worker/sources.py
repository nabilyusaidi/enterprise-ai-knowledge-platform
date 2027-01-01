"""Loads the enabled packs and creates their connectors."""

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import import_module

from knowledge_platform.core import (
    Connector,
    Document,
    Pack,
    PackRegistry,
    PackSettingsError,
    PackSource,
)
from knowledge_platform.worker.settings import (
    WorkerSettings,
    WorkerSettingsError,
    load_worker_settings,
    pack_settings,
)

_PACKS = "knowledge_platform.packs"

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReadableSource:
    """One connector, with the pack's description of its source and how often to check it."""

    connector: Connector
    source: PackSource
    interval_seconds: int

    @property
    def key(self) -> tuple[str, str]:
        return self.connector.source, self.connector.instance


def load_sources(environment: Mapping[str, str]) -> tuple[ReadableSource, ...]:
    """Create every connector of the enabled packs.

    Raises WorkerSettingsError when a setting is wrong. The message leaves out the values.
    """
    settings = load_worker_settings(environment)
    registry = PackRegistry(packs=tuple(_load_pack(name) for name in settings.packs))
    connectors = _create_connectors(registry, environment)
    read = {connector.source for connector in connectors}
    _refuse_documents(registry, read)
    _check_intervals(settings, registry, read)
    return tuple(
        ReadableSource(
            connector=connector,
            source=registry.source(connector.source),
            interval_seconds=settings.interval_of(connector.source),
        )
        for connector in connectors
    )


def _create_connectors(
    registry: PackRegistry, environment: Mapping[str, str]
) -> tuple[Connector, ...]:
    try:
        return tuple(
            connector
            for pack in registry.packs
            for connector in pack.connectors(pack_settings(environment, pack.name))
        )
    except PackSettingsError as error:
        problem = str(error)
    # Raised out here, because an error raised above would carry the first one.
    raise WorkerSettingsError(f"Pack settings are not usable. {problem}")


def _load_pack(name: str) -> Pack:
    module_name = f"{_PACKS}.{name}"
    try:
        module = import_module(module_name)
    except ModuleNotFoundError as error:
        # A package that the pack itself needs is another problem, with its own message.
        if error.name != module_name:
            raise
        raise WorkerSettingsError(f"ENABLED_PACKS: there is no pack {name!r}") from None
    if module.PACK.name != name:
        # The name decides which settings a pack gets.
        raise WorkerSettingsError(f"ENABLED_PACKS: the pack {name!r} calls itself something else")
    return module.PACK


def _refuse_documents(registry: PackRegistry, read: set[str]) -> None:
    """The worker reads records only, so a source of documents would never be stored in full."""
    documents = sorted(name for name in read if registry.source(name).item_type is Document)
    if documents:
        raise WorkerSettingsError(
            f"ENABLED_PACKS: the worker does not read documents, but a pack connects {documents}"
        )


def _check_intervals(settings: WorkerSettings, registry: PackRegistry, read: set[str]) -> None:
    declared = {source.source for pack in registry.packs for source in pack.sources}
    unknown = sorted(settings.source_intervals.keys() - declared)
    if unknown:
        raise WorkerSettingsError(f"WORKER_SOURCE_INTERVALS: no enabled source {unknown}")
    # An older settings file can still name a source that the worker used to read.
    unused = sorted(settings.source_intervals.keys() - read)
    if unused:
        logger.warning(
            "WORKER_SOURCE_INTERVALS: the worker does not read %s, so its interval is not used",
            ", ".join(unused),
        )
