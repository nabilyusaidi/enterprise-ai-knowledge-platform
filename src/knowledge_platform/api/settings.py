"""API settings, read from environment variables."""

import re
from collections.abc import Mapping
from contextlib import suppress
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, ValidationError

from knowledge_platform.core import ReadOnlyModel


class ApiSettingsError(ValueError):
    """A setting is wrong. The message names the setting and never its value."""


def _require_digits(value: object) -> object:
    # int() also accepts forms such as "1_000" and " 5 ".
    if isinstance(value, str) and not re.fullmatch(r"\d+", value, re.ASCII):
        raise ValueError("must be a whole number")
    return value


def _read_addresses(value: object) -> object:
    if not isinstance(value, str):
        return value
    addresses = []
    with suppress(ValueError):
        addresses = [ip_address(part.strip()) for part in value.split(",")]
    if not addresses:
        raise ValueError("must be IP addresses with commas between them, and no networks")
    return tuple(addresses)


type _WholeNumber = Annotated[int, BeforeValidator(_require_digits)]


class ApiSettings(ReadOnlyModel):
    # The docs pages list every route to anyone who can reach the API.
    docs: Literal["off", "on"] = "off"
    # The project owner decided both times, so a setting can only make them shorter.
    session_idle_minutes: _WholeNumber = Field(default=30, ge=1, le=30)
    session_total_hours: _WholeNumber = Field(default=8, ge=1, le=8)
    session_limit: _WholeNumber = Field(default=100, ge=1, le=1000)
    # Only these may say which address a request really comes from.
    trusted_proxies: Annotated[
        tuple[IPv4Address | IPv6Address, ...], BeforeValidator(_read_addresses)
    ] = ()


def load_api_settings(environment: Mapping[str, str]) -> ApiSettings:
    """Read the settings. Raises ApiSettingsError naming every problem."""
    variables = {name: f"API_{name.upper()}" for name in ApiSettings.model_fields}
    # An empty variable is what an unfilled .env file gives, so it counts as missing.
    values = {
        name: environment[variable]
        for name, variable in variables.items()
        if environment.get(variable)
    }
    try:
        return ApiSettings.model_validate(values)
    except ValidationError as error:
        problems = "; ".join(
            f"{variables[str(item['loc'][0])]}: {item['msg']}"
            for item in error.errors(include_input=False, include_url=False)
        )
    # Raised out here, because an error raised above would carry the first one with its values.
    raise ApiSettingsError(f"API settings are not usable. {problems}")
