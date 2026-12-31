"""Sends searches to the Wazuh indexer, which stores the alerts, with the login of one person.

Every error is raised after the `except` block that found the fault. Raised inside it, even with
`from None`, it would carry the first error, which can hold the request or the answer.
"""

import asyncio
import json
import logging
import re
import ssl
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Annotated, Literal, Self

import httpx2
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    FailFast,
    Field,
    SecretStr,
    ValidationError,
)

from knowledge_platform.core import (
    ReadOnlyModel,
    RequiredText,
    RetrievalError,
    TemporaryRetrievalError,
)

# They log the status line of each answer, in which a server can put any text.
for _name in ("httpx2", "httpcore2"):
    logging.getLogger(_name).setLevel(logging.WARNING)

_PATH = "/wazuh-alerts-*/_search"
# Without these the indexer leaves out what it cannot search, and the answer looks complete.
_NOTHING_LEFT_OUT = {
    "ignore_unavailable": "false",
    "allow_no_indices": "false",
    "expand_wildcards": "open,closed",
    "allow_partial_search_results": "false",
}
# 101 alerts with log lines of 64 KB take about 8 MB.
_MAX_ANSWER_BYTES = 16_000_000
# Each list or object takes far more memory than its text.
_MAX_PARTS = 500_000
# A text with its quotes. The last quote is optional and nothing is tried twice, so that a text
# without an end cannot make the search slow.
_TEXT = re.compile(rb'"[^"\\]*+(?:\\.[^"\\]*+)*+"?', re.DOTALL)
_MAX_ERROR_BYTES = 65_536
# The indexer stops a little earlier than we do, so that its own answer can still arrive.
_INDEXER_MARGIN_MILLISECONDS = 500
_TEMPORARY_STATUSES = frozenset({408, 429})
_REFUSALS = {
    401: "Wazuh refused the login",
    403: "this login may not read the alerts in Wazuh",
    404: "Wazuh has no alert index",
}
# A larger whole number is no value of any field we read, and Python refuses very long ones.
_MAX_DIGITS = 20

_ADDRESS = re.compile(r"(https://(?:[\w.-]+|\[[0-9a-f:]+\])(?::(\d{1,5}))?)/?", re.ASCII)


def _check_address(value: object) -> str:
    match = _ADDRESS.fullmatch(value) if isinstance(value, str) else None
    if match and 1 <= int(match[2] or 443) <= 65535 and _client_accepts(match[1]):
        return match[1]
    raise ValueError("must look like https://127.0.0.1:9200, without a path or a password")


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


def _refuse_colon(value: str) -> str:
    # The colon ends the name in the login header, so another login would be sent.
    if ":" in value:
        raise ValueError("must not contain a colon")
    return value


def _require_encodable(value: SecretStr) -> SecretStr:
    encodable = False
    # Outside the block below, because this error holds the password.
    with suppress(UnicodeEncodeError):
        encodable = bool(value.get_secret_value().encode())
    if not encodable:
        raise ValueError("must be valid Unicode")
    return value


class WazuhLogin(ReadOnlyModel):
    """The login of one person. It is never saved."""

    name: Annotated[RequiredText, AfterValidator(_refuse_colon)]
    password: Annotated[SecretStr, Field(min_length=1), AfterValidator(_require_encodable)]


class IndexerSettings(ReadOnlyModel):
    """How to reach the indexer. `instance` names this Wazuh server in every citation."""

    url: Annotated[str, BeforeValidator(_check_address)]
    instance: RequiredText = Field(max_length=63)
    certificate_authority: Path
    # For a certificate that names another host than the address does.
    server_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]+$", max_length=253)
    # For one whole request.
    timeout_seconds: Annotated[int, BeforeValidator(_require_digits)] = Field(
        default=10, ge=1, le=60
    )


@dataclass(frozen=True)
class Hit:
    """One stored alert. `index` and `id` say where the indexer keeps it."""

    index: str
    id: str
    source: Mapping[str, object] = field(repr=False)


@dataclass(frozen=True)
class SearchAnswer:
    """The alerts that were found, and how many match in total."""

    hits: tuple[Hit, ...]
    total: int


class _Part(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class _Shards(_Part):
    failed: int = Field(ge=0)


class _Total(_Part):
    value: int = Field(ge=0)
    # Any other relation means that the number is only a lower limit.
    relation: Literal["eq"]


class _Hit(_Part):
    index: str = Field(alias="_index")
    id: str = Field(alias="_id")
    # Not looked into here, so that one odd alert does not fail the whole answer.
    source: dict[str, object] = Field(alias="_source")


class _Hits(_Part):
    total: _Total
    # Without FailFast an answer full of wrong items takes far more memory than its size.
    hits: Annotated[list[_Hit], FailFast()]


class _Answer(_Part):
    timed_out: bool
    shards: _Shards = Field(alias="_shards")
    hits: _Hits


class Indexer:
    """The connection of one person. Close it, or use it in `async with`."""

    def __init__(
        self,
        settings: IndexerSettings,
        login: WazuhLogin,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        # Names this Wazuh server in every citation.
        self.instance = settings.instance
        self._timeout_seconds = settings.timeout_seconds
        # The name that the certificate must have, when it is not the host of the address.
        self._extensions = {"sni_hostname": settings.server_name} if settings.server_name else {}
        self._client = httpx2.AsyncClient(
            base_url=settings.url,
            auth=httpx2.BasicAuth(login.name, login.password.get_secret_value()),
            timeout=settings.timeout_seconds,
            verify=True if transport else _checked_connection(settings.certificate_authority),
            transport=transport,
            # A proxy or a login named in the environment must not be used.
            trust_env=False,
            # Another address must never receive the login.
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

    async def search(self, body: Mapping[str, object]) -> SearchAnswer:
        """Run one search over all alerts. `size` in the body is the most hits it may return.

        Raises TemporaryRetrievalError when trying again later can help, and otherwise
        RetrievalError. An incomplete answer is an error too.
        """
        most_hits = body["size"]
        milliseconds = self._timeout_seconds * 1000 - _INDEXER_MARGIN_MILLISECONDS
        request = {**body, "track_total_hits": True, "timeout": f"{milliseconds}ms"}
        # In a thread, so that a large answer holds up other work for a shorter time.
        answer = await asyncio.to_thread(_read_answer, await self._post(request))
        if answer.timed_out or answer.shards.failed:
            raise TemporaryRetrievalError("Wazuh could not search all alerts")
        if len(answer.hits.hits) > most_hits:
            raise RetrievalError("Wazuh gave an answer we cannot read")
        return SearchAnswer(
            hits=tuple(Hit(item.index, item.id, item.source) for item in answer.hits.hits),
            total=answer.hits.total.value,
        )

    async def _post(self, request: Mapping[str, object]) -> bytes:
        seconds = self._timeout_seconds
        body = bytearray()
        # The status stays 0 until the server answers.
        status, compressed, fault, wrong_certificate = 0, False, None, False
        try:
            # The client's own limit counts for each read, so a slow answer could take for ever.
            async with (
                asyncio.timeout(seconds),
                self._client.stream(
                    "POST",
                    _PATH,
                    params=_NOTHING_LEFT_OUT,
                    json=request,
                    extensions=self._extensions,
                ) as response,
            ):
                status, compressed = response.status_code, _is_compressed(response.headers)
                limit = _MAX_ANSWER_BYTES if status == httpx2.codes.OK else _MAX_ERROR_BYTES
                if not compressed:
                    async for part in response.aiter_raw():
                        body += part
                        if len(body) > limit:
                            break
        except TimeoutError, httpx2.TimeoutException:
            fault = f"Wazuh gave no answer within {seconds} second(s)"
        except httpx2.RequestError as error:
            # Only the kind of error, because its message can repeat what was sent.
            fault = f"Wazuh cannot be reached: {type(error).__name__}"
            wrong_certificate = _is_about_the_certificate(error)
        if wrong_certificate:
            raise RetrievalError("the certificate of Wazuh is not the expected one")
        # A known error status says more than the fault that cut off the rest of the answer.
        if fault is not None and status in {0, httpx2.codes.OK}:
            raise TemporaryRetrievalError(fault)
        _check_status(status, bytes(body))
        if compressed:
            raise RetrievalError("Wazuh sent a compressed answer")
        if len(body) > _MAX_ANSWER_BYTES:
            raise RetrievalError("the answer of Wazuh is too large, so ask for fewer alerts")
        return bytes(body)


def _checked_connection(authority: Path) -> ssl.SSLContext:
    """Trusts only this authority, and checks that the certificate has the expected name.

    Unlike the default context of Python, it accepts an authority without a key usage extension,
    as Wazuh makes it, and never saves the keys of the connection.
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
        raise RetrievalError("the file with the certificate authority of Wazuh cannot be read")
    return context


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


def _check_status(status: int, body: bytes) -> None:
    if status == httpx2.codes.OK:
        return
    if status in _REFUSALS:
        raise RetrievalError(_REFUSALS[status])
    if status == httpx2.codes.BAD_REQUEST and _names_a_closed_index(body):
        raise RetrievalError("an alert index is closed in Wazuh, so no search is complete")
    message = f"Wazuh answered with status {status}"
    if status in _TEMPORARY_STATUSES or status >= 500:
        raise TemporaryRetrievalError(message)
    raise RetrievalError(message)


def _names_a_closed_index(body: bytes) -> bool:
    # Not a search in the text: that can repeat a value somebody searched for.
    with suppress(ValueError, RecursionError, TypeError, KeyError):
        return json.loads(body)["error"]["type"] == "index_closed_exception"
    return False


def _read_answer(body: bytes) -> _Answer:
    # Brackets in the text of a log line are not parts. Taking the texts out is only worth it when
    # the quick count is too high.
    if _brackets(body) > _MAX_PARTS and _brackets(_TEXT.sub(b"", body)) > _MAX_PARTS:
        raise RetrievalError("the answer of Wazuh has too many parts, so ask for fewer alerts")
    # Python's own reader, because the other one refuses the whole answer when a single alert
    # holds half of a surrogate pair.
    with suppress(ValueError, RecursionError, ValidationError):
        return _Answer.model_validate(json.loads(body, parse_int=_whole_number))
    raise RetrievalError("Wazuh gave an answer we cannot read")


def _brackets(body: bytes) -> int:
    return body.count(b"[") + body.count(b"{")


def _whole_number(digits: str) -> int | str:
    return int(digits) if len(digits) <= _MAX_DIGITS else digits
