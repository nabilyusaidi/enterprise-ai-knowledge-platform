"""Asks the model server one question over the chat completions API of vLLM.

Every error is raised after the `except` block that found the fault. Raised inside it, it would
carry the first error, which can hold the question or the answer.
"""

import asyncio
import logging
import ssl
from collections.abc import Mapping
from contextlib import suppress
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Annotated, Self

import httpx2
from pydantic import BaseModel, ConfigDict, FailFast, Field, ValidationError

from knowledge_platform.agent.model_settings import VARIABLES, ModelSettings, ModelSettingsError

# They log the status line of each answer, in which a server can put any text.
for _name in ("httpx2", "httpcore2"):
    logging.getLogger(_name).setLevel(logging.WARNING)

TEMPERATURE = 0.0
THINKING = False
RETRY_DELAY_SECONDS = 1.0
_CONNECT_SECONDS = 5
_PATH = "/v1/chat/completions"
_TEMPORARY_STATUSES = frozenset({408, 429})
_REFUSALS = {
    400: "It can be too long for the model",
    404: "The server does not have this model in this version",
}


class ExplanationProblem(StrEnum):
    NO_MODEL = "no_model"
    NO_ANSWER = "no_answer"
    TOO_SLOW = "too_slow"
    TOO_LARGE = "too_large"
    INVALID_ANSWER = "invalid_answer"


class ModelError(Exception):
    """There is no usable answer. The message is our own text, without anything from the server."""

    def __init__(self, problem: ExplanationProblem, message: str) -> None:
        super().__init__(message)
        self.problem = problem


class _TemporaryModelError(ModelError):
    """Asking again can help."""


class _Part(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class _Message(_Part):
    content: str | None


class _Choice(_Part):
    message: _Message
    finish_reason: str | None


class _Completion(_Part):
    model: str
    # Without FailFast an answer full of wrong items takes far more memory than its size.
    choices: Annotated[list[_Choice], Field(min_length=1, max_length=1), FailFast()]


class ModelClient:
    """The connection to the model server of the settings. Close it, or use it in `async with`.

    Raises ModelSettingsError when the certificate authority cannot be read.
    """

    def __init__(self, settings: ModelSettings) -> None:
        self.settings = settings
        authority = settings.certificate_authority
        self._client = httpx2.AsyncClient(
            base_url=settings.url,
            timeout=httpx2.Timeout(settings.time_limit_seconds, connect=_CONNECT_SECONDS),
            verify=True if authority is None else _checked_connection(authority),
            # A proxy named in the environment must not be used.
            trust_env=False,
            # Another address must never receive the evidence.
            follow_redirects=False,
            # Only a request. An answer that is compressed all the same is refused unread.
            headers={"accept-encoding": "identity"},
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def refuse_too_long(self, instructions: str, data: str) -> None:
        """Raises ModelError when `ask` would not send these."""
        limit = self.settings.max_input_characters
        if len(instructions) + len(data) > limit:
            raise ModelError(
                ExplanationProblem.TOO_LARGE, f"The results are longer than {limit} characters"
            )

    async def ask(self, instructions: str, data: str, answer_schema: Mapping[str, object]) -> str:
        """Return the text of the model. It is not checked against `answer_schema` here.

        Raises ModelError. The caller limits the total time.
        """
        settings = self.settings
        self.refuse_too_long(instructions, data)
        request = {
            "model": settings.served_name,
            "messages": [
                {"role": "system", "content": instructions},
                {"role": "user", "content": data},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "explanation", "schema": answer_schema},
            },
            "chat_template_kwargs": {"enable_thinking": THINKING},
            "temperature": TEMPERATURE,
            "max_completion_tokens": settings.max_answer_tokens,
            "stream": False,
        }
        body = await self._post_until_answered(request)
        return _read_text(body, settings)

    async def _post_until_answered(self, request: Mapping[str, object]) -> bytes:
        calls = 1
        while True:
            try:
                return await self._post(request)
            except _TemporaryModelError:
                if calls == self.settings.max_calls:
                    raise
            await asyncio.sleep(RETRY_DELAY_SECONDS * 2 ** (calls - 1))
            calls += 1

    async def _post(self, request: Mapping[str, object]) -> bytes:
        limit = self.settings.max_answer_bytes
        body = bytearray()
        # The status stays 0 until the server answers.
        status, compressed, fault = 0, False, None
        try:
            async with self._client.stream("POST", _PATH, json=request) as response:
                status, compressed = response.status_code, _is_compressed(response.headers)
                # The text of an error can repeat the question, so it is not read.
                if status == httpx2.codes.OK and not compressed:
                    async for part in response.aiter_raw():
                        body += part
                        if len(body) > limit:
                            break
        except httpx2.RequestError as error:
            # Only the kind of error, because its message can repeat what was sent.
            fault = _fault(error, self.settings)
        # A known error status says more than the fault that cut off the rest of the answer.
        if fault is not None and status in {0, httpx2.codes.OK}:
            raise fault
        _check_status(status)
        if compressed:
            raise ModelError(
                ExplanationProblem.INVALID_ANSWER, "The model server sent a compressed answer"
            )
        if len(body) > limit:
            raise ModelError(
                ExplanationProblem.TOO_LARGE, f"The answer is larger than {limit} bytes"
            )
        return bytes(body)


def too_slow_reason(settings: ModelSettings) -> str:
    return f"The model gave no answer within {settings.time_limit_seconds} seconds"


def _checked_connection(authority: Path) -> ssl.SSLContext:
    """Trusts only this authority, and checks that the certificate has the expected name.

    Unlike the default context of Python, it never saves the keys of the connection.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # The subject of a certificate is not a checked list of names.
    context.hostname_checks_common_name = False
    loaded = False
    # A file without a certificate gives an SSLError, which is an OSError too.
    with suppress(OSError):
        context.load_verify_locations(cafile=authority)
        loaded = True
    if not loaded:
        raise ModelSettingsError(f"{VARIABLES['certificate_authority']}: cannot be read")
    return context


def _fault(error: httpx2.RequestError, settings: ModelSettings) -> ModelError:
    if _is_about_the_certificate(error):
        return ModelError(
            ExplanationProblem.NO_ANSWER,
            "The certificate of the model server is not the expected one",
        )
    if isinstance(error, httpx2.TimeoutException) and not isinstance(error, httpx2.ConnectTimeout):
        return ModelError(ExplanationProblem.TOO_SLOW, too_slow_reason(settings))
    return _TemporaryModelError(
        ExplanationProblem.NO_ANSWER,
        f"The model server cannot be reached: {type(error).__name__}",
    )


def _is_about_the_certificate(error: BaseException) -> bool:
    current: BaseException | None = error
    while current is not None:
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        current = current.__cause__ or current.__context__
    return False


def _is_compressed(headers: httpx2.Headers) -> bool:
    """A small compressed answer can become very large."""
    encodings = headers.get_list("content-encoding", split_commas=True)
    return any(encoding.strip().lower() not in {"", "identity"} for encoding in encodings)


def _check_status(status: int) -> None:
    if status == httpx2.codes.OK:
        return
    message = f"The model server refused the question with status {status}"
    if status in _TEMPORARY_STATUSES or status >= 500:
        raise _TemporaryModelError(ExplanationProblem.NO_ANSWER, message)
    hint = _REFUSALS.get(status)
    raise ModelError(
        ExplanationProblem.NO_ANSWER, message if hint is None else f"{message}. {hint}"
    )


def _read_text(body: bytes, settings: ModelSettings) -> str:
    answer = None
    with suppress(ValidationError):
        answer = _Completion.model_validate_json(body)
    if answer is None or answer.model != settings.served_name:
        raise ModelError(
            ExplanationProblem.INVALID_ANSWER, "The model server gave an answer we cannot read"
        )
    (choice,) = answer.choices
    # What is left of a cut answer can look complete.
    if choice.finish_reason == "length":
        raise ModelError(
            ExplanationProblem.TOO_LARGE,
            f"The answer is longer than {settings.max_answer_tokens} tokens, or than the model"
            " can write",
        )
    if choice.finish_reason != "stop" or choice.message.content is None:
        raise ModelError(ExplanationProblem.INVALID_ANSWER, "The model did not finish its answer")
    return choice.message.content
