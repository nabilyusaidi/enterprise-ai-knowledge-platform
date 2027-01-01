"""Database settings, read from environment variables."""

import re
from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, SecretStr, ValidationError

from knowledge_platform.core import ReadOnlyModel


class DatabaseSettingsError(ValueError):
    """A setting is missing or wrong. The message names the setting and never its value."""


class DatabaseAccount(StrEnum):
    """`OWNER` runs migrations. `APP` reads and writes rows, and cannot change tables."""

    OWNER = "knowledge_owner"
    APP = "knowledge_app"


_PASSWORD_VARIABLES = {
    DatabaseAccount.OWNER: "DATABASE_OWNER_PASSWORD",
    DatabaseAccount.APP: "DATABASE_APP_PASSWORD",
}


def _require_digits(value: object) -> object:
    # int() also accepts forms such as "1_000" and " 5 ".
    if isinstance(value, str) and not re.fullmatch(r"\d+", value, re.ASCII):
        raise ValueError("must be a whole number")
    return value


type _WholeNumber = Annotated[int, BeforeValidator(_require_digits)]


class DatabaseSettings(ReadOnlyModel):
    host: str = Field(min_length=1)
    port: _WholeNumber = Field(ge=1, le=65535)
    name: str = Field(min_length=1, max_length=63)
    account: DatabaseAccount
    password: SecretStr = Field(min_length=1)
    # Without "verify-full" someone between here and the server could read everything. "disable" is
    # for a server on this machine or on its private Docker network.
    ssl_mode: Literal["verify-full", "disable"] = "verify-full"
    connect_timeout_seconds: _WholeNumber = Field(default=5, ge=2, le=60)
    statement_timeout_seconds: _WholeNumber = Field(default=10, ge=1, le=300)
    pool_size: _WholeNumber = Field(default=5, ge=1, le=20)
    pool_timeout_seconds: _WholeNumber = Field(default=5, ge=1, le=60)


def load_database_settings(
    environment: Mapping[str, str], account: DatabaseAccount
) -> DatabaseSettings:
    """Read the settings for one account. Raises DatabaseSettingsError naming every problem."""
    variables = {
        name: f"DATABASE_{name.upper()}"
        for name in DatabaseSettings.model_fields
        if name not in {"account", "password"}
    } | {"password": _PASSWORD_VARIABLES[account]}
    # An empty variable is what an unfilled .env file gives, so it counts as missing.
    values = {
        name: environment[variable]
        for name, variable in variables.items()
        if environment.get(variable)
    }
    try:
        return DatabaseSettings.model_validate(values | {"account": account})
    except ValidationError as error:
        problems = "; ".join(
            f"{variables[str(item['loc'][0])]}: "
            + ("is missing" if item["type"] == "missing" else item["msg"])
            for item in error.errors(include_input=False, include_url=False)
        )
    # Raised out here, because an error raised above would carry the first one with its values.
    raise DatabaseSettingsError(f"Database settings are not usable. {problems}")
