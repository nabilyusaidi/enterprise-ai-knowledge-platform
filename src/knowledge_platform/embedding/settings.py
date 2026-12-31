"""Embedding settings, read from environment variables."""

import re
from collections.abc import Mapping
from typing import Annotated

import httpx2
from pydantic import BeforeValidator, Field, ValidationError

from knowledge_platform.core import ReadOnlyModel

# The worker checks the server and then makes embeddings, so two requests must fit in the five
# minutes that it holds a document.
MAX_TIMEOUT_SECONDS = 120

_ADDRESS = re.compile(r"(https?://(?:[\w.-]+|\[[0-9a-f:]+\])(?::(\d{1,5}))?)/?", re.ASCII)


class EmbeddingSettingsError(ValueError):
    """A setting is wrong. The message names the setting and never its value."""


class EmbeddingModel(ReadOnlyModel):
    """A model with the facts that belong to it. A wrong prefix or size gives bad results."""

    name: str
    revision: str
    dimensions: int
    # Goes in front of a question, never in front of a document.
    query_prefix: str

    @property
    def version(self) -> str:
        return f"{self.name}@{self.revision}"


# See docs/decisions/0008-embedding-model.md. The revision is the one in the server's settings.
_QWEN = EmbeddingModel(
    name="Qwen/Qwen3-Embedding-0.6B",
    revision="97b0c614be4d77ee51c0cef4e5f07c00f9eb65b3",
    dimensions=1024,
    query_prefix=(
        "Instruct: Given a web search query, retrieve relevant passages that answer the query\n"
        "Query:"
    ),
)
_MODELS = {model.name: model for model in (_QWEN,)}


def _require_digits(value: object) -> object:
    # int() also accepts forms such as "1_000" and " 5 ".
    if isinstance(value, str) and not re.fullmatch(r"\d+", value, re.ASCII):
        raise ValueError("must be a whole number")
    return value


def _check_address(value: str) -> str:
    match = _ADDRESS.fullmatch(value)
    if match and 1 <= int(match[2] or 80) <= 65535 and _client_accepts(match[1]):
        return match[1]
    raise ValueError("must look like http://127.0.0.1:8090, without a path or a password")


def _client_accepts(address: str) -> bool:
    # Finds numbers that are no IP address. Later, the client's own error would show the address.
    try:
        httpx2.URL(address)
    except httpx2.InvalidURL:
        return False
    return True


def _find_model(value: object) -> object:
    if not isinstance(value, str):
        return value
    if value not in _MODELS:
        raise ValueError("must be one of: " + ", ".join(_MODELS))
    return _MODELS[value]


type _WholeNumber = Annotated[int, BeforeValidator(_require_digits)]


class EmbeddingSettings(ReadOnlyModel):
    url: Annotated[str, BeforeValidator(_check_address)] = "http://127.0.0.1:8090"
    model: Annotated[EmbeddingModel, BeforeValidator(_find_model)] = _QWEN
    # The server refuses more than 32 texts in one request, its default limit.
    batch_size: _WholeNumber = Field(default=32, ge=1, le=32)
    # For one request, so for one batch of documents.
    timeout_seconds: _WholeNumber = Field(default=30, ge=1, le=MAX_TIMEOUT_SECONDS)


def load_embedding_settings(environment: Mapping[str, str]) -> EmbeddingSettings:
    """Read the settings. Raises EmbeddingSettingsError naming every problem."""
    variables = {name: f"EMBEDDINGS_{name.upper()}" for name in EmbeddingSettings.model_fields}
    # An empty variable is what an unfilled .env file gives, so it counts as missing.
    values = {
        name: environment[variable]
        for name, variable in variables.items()
        if environment.get(variable)
    }
    try:
        return EmbeddingSettings.model_validate(values)
    except ValidationError as error:
        problems = "; ".join(
            f"{variables[str(item['loc'][0])]}: {item['msg']}"
            for item in error.errors(include_input=False, include_url=False)
        )
    # Raised out here, because an error raised above would carry the first one with its values.
    raise EmbeddingSettingsError(f"Embedding settings are not usable. {problems}")
