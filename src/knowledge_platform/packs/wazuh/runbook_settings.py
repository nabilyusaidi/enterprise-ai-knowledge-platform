"""Where people can read the runbooks, read from an environment variable."""

import re
from collections.abc import Mapping
from typing import Annotated
from urllib.parse import unquote

from pydantic import AnyHttpUrl, BeforeValidator, TypeAdapter, ValidationError

from knowledge_platform.core import ReadOnlyModel

_VARIABLES = {"url": "PACK_WAZUH__RUNBOOKS_URL"}
# The server with an optional port, then the parts of the path. A part is never empty.
_ADDRESS = re.compile(
    r"(https?://(?:[\w-]+(?:\.[\w-]+)*|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?"
    r"((?:/(?:[\w.~!$&'()*+,;=:@-]|%[0-9A-Fa-f]{2})+)*))/?",
    re.ASCII,
)
_HTTP_URL = TypeAdapter(AnyHttpUrl)


class RunbookSettingsError(ValueError):
    """The setting is wrong. The message names it and never shows its value."""


def _check_address(value: object) -> object:
    if value is None:
        return None
    match = _ADDRESS.fullmatch(value) if isinstance(value, str) else None
    if (
        match
        and 1 <= int(match[2] or 443) <= 65535
        # A browser would remove these parts, also when they are encoded.
        and not {".", ".."} & {unquote(part) for part in match[3].split("/")}
        and _browser_accepts(match[1])
    ):
        return match[1]
    raise ValueError(
        "must be an http or https address such as https://wiki.internal/runbooks, without a user"
        " name, a password, a query, a fragment, '.' or '..' as a part of the path, or characters"
        " that are not encoded"
    )


def _browser_accepts(address: str) -> bool:
    # Pydantic reads an address by the same standard as browsers. It finds wrong IP addresses.
    try:
        _HTTP_URL.validate_python(address)
    except ValidationError:
        return False
    return True


class RunbookSettings(ReadOnlyModel):
    """`url` is the address that holds the runbook files, without a slash at the end.

    None means that the runbooks have no address, so no link is shown.
    """

    url: Annotated[str | None, BeforeValidator(_check_address)] = None


def load_runbook_settings(environment: Mapping[str, str]) -> RunbookSettings:
    """Read the settings. Raises RunbookSettingsError naming every problem."""
    # An empty variable is what an unfilled .env file gives, so it counts as missing.
    values = {
        name: environment[variable]
        for name, variable in _VARIABLES.items()
        if environment.get(variable)
    }
    try:
        return RunbookSettings.model_validate(values)
    except ValidationError as error:
        problems = "; ".join(
            f"{_VARIABLES[str(item['loc'][0])]}: {item['msg']}"
            for item in error.errors(include_input=False, include_url=False)
        )
    # Raised out here, because an error raised above would carry the first one with its values.
    raise RunbookSettingsError(f"Runbook settings are not usable. {problems}")
