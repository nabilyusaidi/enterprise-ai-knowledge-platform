"""What ingestion and retrieval may expect from an embedder, and how it fails."""

from collections.abc import Sequence
from typing import Protocol


class EmbeddingError(Exception):
    """The text or the server's answer is not usable, and trying again will not help.

    No message holds any text that was sent, or the answer of the server.
    """


class TextTooLongError(EmbeddingError):
    """A text is longer than the model can read. It is never cut silently."""


class TemporaryEmbeddingError(EmbeddingError):
    """The server is busy, broken or not reachable. Worth trying again later."""


class Embedder(Protocol):
    """Turns text into embeddings of length one, which all have the same size."""

    @property
    def model_version(self) -> str:
        """Name and revision. Only embeddings with the same value can be compared."""
        ...

    @property
    def dimensions(self) -> int:
        """How many numbers each embedding has."""
        ...

    @property
    def batch_size(self) -> int:
        """How many texts go into one request to the server."""
        ...

    @property
    def timeout_seconds(self) -> int:
        """After how long the embedder ends one request by itself."""
        ...

    async def embed_documents(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        """One embedding for each text, in the same order. When one text fails, the call fails."""
        ...

    async def embed_query(self, text: str) -> tuple[float, ...]:
        """The embedding of a question, to compare with the embeddings of documents."""
        ...
