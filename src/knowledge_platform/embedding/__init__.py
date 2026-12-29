"""Shared embedder used by ingestion and retrieval."""

from knowledge_platform.embedding.client import EmbeddingClient
from knowledge_platform.embedding.embedder import (
    Embedder,
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
)
from knowledge_platform.embedding.settings import (
    EmbeddingModel,
    EmbeddingSettings,
    EmbeddingSettingsError,
    load_embedding_settings,
)

__all__ = [
    "Embedder",
    "EmbeddingClient",
    "EmbeddingError",
    "EmbeddingModel",
    "EmbeddingSettings",
    "EmbeddingSettingsError",
    "TemporaryEmbeddingError",
    "TextTooLongError",
    "load_embedding_settings",
]
