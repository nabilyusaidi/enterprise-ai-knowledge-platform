"""Loads the enabled packs and creates their connectors."""

from collections.abc import Mapping
from dataclasses import dataclass
from importlib import import_module

from knowledge_platform.core import Connector, Pack, PackRegistry, PackSettingsError, PackSource
from knowledge_platform.worker.settings import (
    WorkerSettings,
    WorkerSettingsError,
    load_worker_settings,
    pack_settings,
)

_PACKS = "knowledge_platform.packs"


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
    _check_intervals(settings, {connector.source for connector in connectors})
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


def _check_intervals(settings: WorkerSettings, sources: set[str]) -> None:
    unknown = sorted(settings.source_intervals.keys() - sources)
    if unknown:
        raise WorkerSettingsError(f"WORKER_SOURCE_INTERVALS: no enabled source {unknown}")
