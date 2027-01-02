"""Settings of the model server, read from environment variables."""

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated

import httpx2
from pydantic import BeforeValidator, Field, ValidationError, ValidationInfo, field_validator

from knowledge_platform.core import ReadOnlyModel

VARIABLES = {
    "url": "MODEL_URL",
    "certificate_authority": "MODEL_CERTIFICATE_AUTHORITY",
    "name": "MODEL_NAME",
    "version": "MODEL_VERSION",
    "max_input_characters": "MODEL_MAX_INPUT_CHARACTERS",
    "max_answer_tokens": "MODEL_MAX_ANSWER_TOKENS",
    "max_answer_bytes": "MODEL_MAX_ANSWER_BYTES",
    "max_calls": "MODEL_MAX_CALLS",
    "time_limit_seconds": "MODEL_TIME_LIMIT_SECONDS",
}

_PORT = r"(?::(\d{1,5}))?"
# Only numbers: the name localhost can be pointed at another computer.
_SAME_COMPUTER = re.compile(rf"(http://(?:127\.0\.0\.1|\[::1\]){_PORT})/?", re.ASCII)
# Each part between two dots has a letter or digit at both ends.
_HOST_PART = r"\w(?:[\w-]*\w)?"
_ENCRYPTED = re.compile(
    rf"(https://(?:{_HOST_PART}(?:\.{_HOST_PART})*|\[[0-9a-f:]+\]){_PORT})/?",
    re.ASCII,
)


class ModelSettingsError(ValueError):
    """A setting is missing or wrong. The message names the setting and never its value."""


def _check_address(value: object) -> str:
    text = value if isinstance(value, str) else ""
    match = _SAME_COMPUTER.fullmatch(text) or _ENCRYPTED.fullmatch(text)
    if match and 1 <= int(match[2] or 443) <= 65535 and _client_accepts(match[1]):
        return match[1]
    raise ValueError(
        "must look like https://models.example:8000, without a path or a password. Only"
        " http://127.0.0.1 and http://[::1] may do without https"
    )


def _client_accepts(address: str) -> bool:
    try:
        httpx2.URL(address)
    except httpx2.InvalidURL:
        return False
    return True


def _require_digits(value: object) -> object:
    # int() also accepts forms such as "1_000" and " 5 ".
    if isinstance(value, str) and not re.fullmatch(r"\d+", value, re.ASCII):
        raise ValueError("must be a whole number")
    return value


def _check_name(value: object) -> object:
    if isinstance(value, str) and re.fullmatch(r"[\w.-]+(/[\w.-]+)?", value, re.ASCII):
        return value
    raise ValueError("must look like Qwen/Qwen3-8B-AWQ")


def _check_version(value: object) -> object:
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value):
        return value
    raise ValueError("must be the full commit of the model: 40 digits and letters from a to f")


class ModelSettings(ReadOnlyModel):
    """Where the model runs, which one it is, and what one explanation may use."""

    url: Annotated[str, BeforeValidator(_check_address)]
    # Only this authority is trusted, so a server of somebody else is refused.
    certificate_authority: Path | None = Field(default=None, validate_default=True)
    name: Annotated[str, BeforeValidator(_check_name)] = Field(max_length=200)
    version: Annotated[str, BeforeValidator(_check_version)]
    # Instructions and data together.
    max_input_characters: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=30_000, ge=1_000, le=400_000
    )
    max_answer_tokens: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=1_500, ge=100, le=8_000
    )
    # An answer full of wrong fields needs about 200 times its size in memory.
    max_answer_bytes: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=100_000, ge=1_000, le=200_000
    )
    max_calls: Annotated[int, BeforeValidator(_require_digits)] = Field(default=2, ge=1, le=3)
    # For one explanation, with every call and the waiting between them.
    time_limit_seconds: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=60, ge=5, le=300
    )

    @field_validator("certificate_authority")
    @classmethod
    def _is_there_for_https(cls, path: Path | None, info: ValidationInfo) -> Path | None:
        if path is None and info.data.get("url", "").startswith("https:"):
            raise ValueError("is needed for an https address")
        return path

    @property
    def served_name(self) -> str:
        """The name the server must use. With the version in it, a server that was started with
        another version does not know the model."""
        return f"{self.name}@{self.version}"


def load_model_settings(environment: Mapping[str, str]) -> ModelSettings | None:
    """Read the settings, or return None when there is no address: no model is then used.

    Raises ModelSettingsError naming every problem.
    """
    # An empty variable is what an unfilled .env file gives, so it counts as missing.
    values = {
        name: environment[variable]
        for name, variable in VARIABLES.items()
        if environment.get(variable)
    }
    if "url" not in values:
        return None
    try:
        return ModelSettings.model_validate(values)
    except ValidationError as error:
        problems = "; ".join(
            f"{VARIABLES[str(item['loc'][0])]}: "
            + ("is missing" if item["type"] == "missing" else item["msg"])
            for item in error.errors(include_input=False, include_url=False)
        )
    # Raised out here, because an error raised above would carry the first one with its values.
    raise ModelSettingsError(f"Model settings are not usable. {problems}")
