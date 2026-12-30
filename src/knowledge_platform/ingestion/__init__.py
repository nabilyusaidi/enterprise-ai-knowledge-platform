"""Duplicate checks, splitting into chunks, creating embeddings, writing to storage."""

from knowledge_platform.ingestion.missing_embeddings import EmbeddingMaker, describe_ref
from knowledge_platform.ingestion.page_store import DatabasePageStore
from knowledge_platform.ingestion.splitting import (
    MAX_PASSAGE_LENGTH,
    SPLITTING_VERSION,
    Passage,
    split_text,
)

__all__ = [
    "MAX_PASSAGE_LENGTH",
    "SPLITTING_VERSION",
    "DatabasePageStore",
    "EmbeddingMaker",
    "Passage",
    "describe_ref",
    "split_text",
]
