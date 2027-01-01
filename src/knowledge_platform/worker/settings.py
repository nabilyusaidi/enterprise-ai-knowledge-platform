"""Worker settings, read from environment variables."""

import re
from collections.abc import Mapping
from typing import Annotated

from pydantic import BeforeValidator, Field, ValidationError, ValidationInfo, field_validator

from knowledge_platform.core import ReadOnlyModel

_PACK_NAME = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_VARIABLES = {
    "packs": "ENABLED_PACKS",
    "interval_seconds": "WORKER_INTERVAL_SECONDS",
    "source_intervals": "WORKER_SOURCE_INTERVALS",
    "concurrency": "WORKER_CONCURRENCY",
    "keep_finished_days": "WORKER_KEEP_FINISHED_DAYS",
    "keep_failed_days": "WORKER_KEEP_FAILED_DAYS",
}
KEEP_FINISHED_DAYS = 7
KEEP_FAILED_DAYS = 30


class WorkerSettingsError(ValueError):
    """A setting is missing or wrong. The message names the setting and never its value."""


def _require_digits(value: object) -> object:
    # int() also accepts forms such as "1_000" and " 5 ".
    if isinstance(value, str) and not re.fullmatch(r"\d+", value, re.ASCII):
        raise ValueError("must be a whole number")
    return value


def _split_names(value: object) -> object:
    if not isinstance(value, str):
        return value
    names = tuple(name.strip() for name in value.split(","))
    if not all(_PACK_NAME.fullmatch(name) for name in names):
        raise ValueError("must be pack names with a comma between them")
    if len(set(names)) != len(names):
        raise ValueError("must name each pack once")
    return names


def _split_intervals(value: object) -> object:
    if not isinstance(value, str):
        return value
    parts = [part.partition("=") for part in value.split(",")]
    intervals = {name.strip(): seconds.strip() for name, _, seconds in parts}
    if "" in intervals or len(intervals) != len(parts):
        raise ValueError("must look like assets=3600,runbooks=600, with each source once")
    return intervals


type _Interval = Annotated[int, BeforeValidator(_require_digits), Field(ge=5, le=86_400)]


class WorkerSettings(ReadOnlyModel):
    packs: Annotated[tuple[str, ...], BeforeValidator(_split_names)] = Field(min_length=1)
    interval_seconds: _Interval = 60
    source_intervals: Annotated[dict[str, _Interval], BeforeValidator(_split_intervals)] = {}
    # How many sources are read at the same time.
    concurrency: Annotated[int, BeforeValidator(_require_digits)] = Field(default=2, ge=1, le=10)
    keep_finished_days: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=KEEP_FINISHED_DAYS, ge=1, le=365
    )
    # Longer, so a person can still look into them. The default is checked against the other too.
    keep_failed_days: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=KEEP_FAILED_DAYS, ge=1, le=730, validate_default=True
    )

    @field_validator("keep_failed_days")
    @classmethod
    def _keep_failed_jobs_longer(cls, days: int, info: ValidationInfo) -> int:
        if days <= info.data.get("keep_finished_days", 0):
            raise ValueError(f"must be more than {_VARIABLES['keep_finished_days']}")
        return days

    def interval_of(self, source: str) -> int:
        return self.source_intervals.get(source, self.interval_seconds)


def load_worker_settings(environment: Mapping[str, str]) -> WorkerSettings:
    """Read the settings. Raises WorkerSettingsError naming every problem."""
    # An empty variable is what an unfilled .env file gives, so it counts as missing.
    values = {
        name: environment[variable]
        for name, variable in _VARIABLES.items()
        if environment.get(variable)
    }
    try:
        return WorkerSettings.model_validate(values)
    except ValidationError as error:
        problems = "; ".join(
            f"{_VARIABLES[str(item['loc'][0])]}: "
            + ("is missing" if item["type"] == "missing" else item["msg"])
            for item in error.errors(include_input=False, include_url=False)
        )
    # Raised out here, because an error raised above would carry the first one with its values.
    raise WorkerSettingsError(f"Worker settings are not usable. {problems}")


def pack_settings(environment: Mapping[str, str], pack: str) -> dict[str, str]:
    """The settings of one pack: PACK_WAZUH__ALERTS_FOLDER becomes alerts_folder.

    Two underscores end the name of the pack, so no pack gets the settings of another one.
    """
    prefix = f"PACK_{pack.upper()}__"
    return {
        name.removeprefix(prefix).lower(): value
        for name, value in environment.items()
        if name.startswith(prefix)
    }
