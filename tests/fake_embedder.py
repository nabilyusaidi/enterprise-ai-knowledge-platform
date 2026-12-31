"""An embedder without a model, for tests. Texts that share words get similar embeddings."""

import math
import re
from collections.abc import Sequence
from hashlib import sha256

from knowledge_platform.embedding import EmbeddingError
from knowledge_platform.ingestion.embedding_text import CHECK_START


class FakeEmbedder:
    """Gives the same text the same embedding every time, and remembers what it was asked.

    It refuses the same texts as the real client, except those that are too long. With `error`
    set, every other call raises it, as when the server is down. The batch that only checks the
    server is counted in `checks`. A subclass changes `_answer`, which gets all other batches.
    """

    def __init__(self, *, dimensions: int = 1024, error: EmbeddingError | None = None) -> None:
        self.model_version = "fake-model@1"
        self.dimensions = dimensions
        self.batch_size = 32
        self.timeout_seconds = 30
        self.checks = 0
        self.error = error
        self.document_calls: list[tuple[str, ...]] = []
        self.queries: list[str] = []

    async def embed_documents(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        if isinstance(texts, str):
            raise TypeError("texts must be a list of texts, not one text")
        texts = tuple(texts)
        if texts and texts[0].startswith(CHECK_START):
            self.checks += 1
            return self._embed_all(texts)
        return await self._answer(texts)

    async def _answer(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
        self.document_calls.append(texts)
        return self._embed_all(texts)

    def _embed_all(self, texts: tuple[str, ...]) -> tuple[tuple[float, ...], ...]:
        for text in texts:
            _check(text)
        return tuple(map(self._embed, texts))

    async def embed_query(self, text: str) -> tuple[float, ...]:
        self.queries.append(text)
        _check(text)
        return self._embed(text)

    def _embed(self, text: str) -> tuple[float, ...]:
        if self.error is not None:
            raise self.error
        counts = [0.0] * self.dimensions
        for word in re.findall(r"\w+", text.lower()) or [text]:
            place = int.from_bytes(sha256(word.encode()).digest()[:8])
            counts[place % self.dimensions] += 1.0
        length = math.hypot(*counts)
        return tuple(count / length for count in counts)


def _check(text: str) -> None:
    if not text.strip():
        raise EmbeddingError("the text is empty")
    try:
        text.encode()
    except UnicodeEncodeError:
        pass
    else:
        return
    raise EmbeddingError("the text is not valid Unicode")
