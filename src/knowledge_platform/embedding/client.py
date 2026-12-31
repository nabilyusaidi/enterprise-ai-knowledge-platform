"""Calls the embedding server, which answers in the format of the OpenAI embeddings API.

Every error is raised after the `except` block that found the fault. Raised inside it, even with
`from None`, it would carry the first error, which holds the texts or the server's answer.
"""

import asyncio
import json
import logging
import math
from collections.abc import Iterator, Sequence
from contextlib import suppress
from types import TracebackType
from typing import Annotated, Self

import httpx2
from pydantic import BaseModel, ConfigDict, FailFast, Field, ValidationError

from knowledge_platform.embedding.embedder import (
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
)
from knowledge_platform.embedding.settings import EmbeddingSettings

# They log the status line of each answer, in which a server can put any text.
for _name in ("httpx2", "httpcore2"):
    logging.getLogger(_name).setLevel(logging.WARNING)

# The server refuses a request of more than 2,000,000 bytes. The rest is for the other fields.
_MAX_TEXT_BYTES = 1_990_000
# A number takes about 13 characters in the answer.
_MAX_BYTES_PER_NUMBER = 32
_MAX_OTHER_BYTES = 65_536
# 424 is what the server sends when the model itself failed, for example without GPU memory.
_TEMPORARY_STATUSES = frozenset({408, 424, 429})
# 422 is also sent for other faults, so the message decides.
_TOO_LONG_STATUSES = frozenset({413, 422})
_TOO_LONG_MESSAGE = b"must have less than"


# Without FailFast an answer of 1 MB full of wrong items takes over 300 MB, one error for each.
type _List[T] = Annotated[list[T], FailFast()]


class _Item(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)

    index: int
    embedding: _List[Annotated[float, Field(allow_inf_nan=False)]]


class _Answer(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)

    model: str
    data: _List[_Item]


class EmbeddingClient:
    """The embedder that the API and the worker use. Close it, or use it in `async with`."""

    def __init__(
        self, settings: EmbeddingSettings, *, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        self._settings = settings
        self._client = httpx2.AsyncClient(
            base_url=settings.url,
            timeout=settings.timeout_seconds,
            transport=transport,
            # A proxy named in the environment must not receive the text of our documents.
            trust_env=False,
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

    @property
    def model_version(self) -> str:
        return self._settings.model.version

    @property
    def dimensions(self) -> int:
        return self._settings.model.dimensions

    @property
    def batch_size(self) -> int:
        return self._settings.batch_size

    @property
    def timeout_seconds(self) -> int:
        return self._settings.timeout_seconds

    async def embed_documents(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        """One embedding for each text, in the same order. When one text fails, the call fails.

        The time limit counts for each batch.
        """
        if isinstance(texts, str):
            raise TypeError("texts must be a list of texts, not one text")
        # The caller can change its list while this waits for the server.
        texts = tuple(texts)
        embeddings: list[tuple[float, ...]] = []
        for start, end in list(self._batches(texts)):
            place = f"texts {start + 1} to {end} of {len(texts)}"
            embeddings.extend(await self._embed(texts[start:end], place))
        return tuple(embeddings)

    async def embed_query(self, text: str) -> tuple[float, ...]:
        """The embedding of a question. The prefix of the model is added here."""
        if not text.strip():
            raise EmbeddingError("the question is empty")
        question = self._settings.model.query_prefix + text
        _text_bytes(question, "the question")
        (embedding,) = await self._embed([question], "the question")
        return embedding

    def _batches(self, texts: Sequence[str]) -> Iterator[tuple[int, int]]:
        """Start and end of each batch. Checks every text."""
        start = size = 0
        for position, text in enumerate(texts):
            name = f"text {position + 1} of {len(texts)}"
            if not text.strip():
                raise EmbeddingError(f"{name} is empty")
            length = _text_bytes(text, name)
            if position - start == self._settings.batch_size or size + length > _MAX_TEXT_BYTES:
                yield start, position
                start, size = position, 0
            size += length
        if start < len(texts):
            yield start, len(texts)

    async def _embed(self, texts: Sequence[str], place: str) -> list[tuple[float, ...]]:
        body = await self._post(texts, place)
        answer = _read_answer(body)
        if answer.model != self._settings.model.name:
            raise EmbeddingError(
                f"the embedding server runs another model than {self._settings.model.name}"
            )
        by_index = {item.index: item.embedding for item in answer.data}
        if len(answer.data) != len(texts) or by_index.keys() != set(range(len(texts))):
            raise EmbeddingError(
                f"the embedding server must give one embedding per text: sent {len(texts)}, "
                f"got {len(answer.data)}"
            )
        return [self._normalised(by_index[index]) for index in range(len(texts))]

    async def _post(self, texts: Sequence[str], place: str) -> bytes:
        limit = len(texts) * self.dimensions * _MAX_BYTES_PER_NUMBER + _MAX_OTHER_BYTES
        request = {
            "model": self._settings.model.name,
            "input": list(texts),
            "encoding_format": "float",
        }
        seconds = self._settings.timeout_seconds
        body = bytearray()
        # The status stays 0 until the server answers.
        status, compressed, fault = 0, False, None
        try:
            # The client's own limit counts for each read, so a slow answer could take for ever.
            async with (
                asyncio.timeout(seconds),
                self._client.stream("POST", "/v1/embeddings", json=request) as response,
            ):
                status, compressed = response.status_code, _is_compressed(response.headers)
                if not compressed:
                    async for part in response.aiter_raw():
                        body += part
                        if len(body) > limit:
                            break
        except TimeoutError, httpx2.TimeoutException:
            fault = f"the embedding server gave no answer within {seconds} second(s)"
        except httpx2.RequestError as error:
            # Only the kind of error, because its message can repeat what was sent.
            fault = f"the embedding server cannot be reached: {type(error).__name__}"
        # A known error status says more than the fault that cut off the rest of the answer.
        if fault is not None and status in {0, httpx2.codes.OK}:
            raise TemporaryEmbeddingError(fault)
        _check_status(status, bytes(body), place)
        if compressed:
            raise EmbeddingError("the embedding server sent a compressed answer")
        if len(body) > limit:
            raise EmbeddingError("the answer of the embedding server is too large")
        return bytes(body)

    def _normalised(self, embedding: list[float]) -> tuple[float, ...]:
        if len(embedding) != self.dimensions:
            raise EmbeddingError(
                f"an embedding has {len(embedding)} numbers, expected {self.dimensions}"
            )
        length = math.hypot(*embedding)
        if not 0 < length < math.inf:
            raise EmbeddingError("an embedding has no usable length")
        return tuple(number / length for number in embedding)


def _read_answer(body: bytes) -> _Answer:
    with suppress(ValidationError):
        return _Answer.model_validate_json(body)
    raise EmbeddingError("the embedding server gave an answer we cannot read")


def _is_compressed(headers: httpx2.Headers) -> bool:
    """Unpacking could take seconds in one step, which no time limit can interrupt."""
    encodings = headers.get_list("content-encoding", split_commas=True)
    return any(encoding.strip().lower() not in {"", "identity"} for encoding in encodings)


def _text_bytes(text: str, name: str) -> int:
    """How much of a request the text takes."""
    size = None
    with suppress(UnicodeEncodeError):
        size = len(json.dumps(text, ensure_ascii=False).encode()) + 1
    if size is None:
        raise EmbeddingError(f"{name} is not valid Unicode")
    if size > _MAX_TEXT_BYTES:
        raise TextTooLongError(f"{name} is too long for the embedding model")
    return size


def _check_status(status: int, body: bytes, place: str) -> None:
    if status == httpx2.codes.OK:
        return
    if status in _TOO_LONG_STATUSES and _TOO_LONG_MESSAGE in body:
        raise TextTooLongError(f"too long for the embedding model: {place}")
    message = f"the embedding server answered with status {status}"
    if status in _TEMPORARY_STATUSES or status >= 500:
        raise TemporaryEmbeddingError(message)
    raise EmbeddingError(message)
