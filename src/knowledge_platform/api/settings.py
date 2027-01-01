"""API settings, read from environment variables."""

from collections.abc import Mapping
from typing import Literal

from pydantic import ValidationError

from knowledge_platform.core import ReadOnlyModel


class ApiSettingsError(ValueError):
    """A setting is wrong. The message names the setting and never its value."""


class ApiSettings(ReadOnlyModel):
    # The docs pages list every route to anyone who can reach the API.
    docs: Literal["off", "on"] = "off"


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
