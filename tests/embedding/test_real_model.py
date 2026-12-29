"""Runs only on request, because it needs the embedding server: docs/setup/embeddings.md."""

import math
import os
from collections.abc import AsyncIterator

import pytest

from knowledge_platform.embedding import (
    EmbeddingClient,
    TextTooLongError,
    load_embedding_settings,
)

pytestmark = [
    pytest.mark.anyio,
    pytest.mark.skipif(
        os.environ.get("TEST_REAL_EMBEDDINGS") != "1",
        reason="needs the embedding server, set TEST_REAL_EMBEDDINGS=1 to run it",
    ),
]


@pytest.fixture
async def client() -> AsyncIterator[EmbeddingClient]:
    async with EmbeddingClient(load_embedding_settings(os.environ)) as client:
        yield client


async def test_the_real_model_finds_the_right_text(client: EmbeddingClient) -> None:
    texts = [
        "Failed logins: many wrong passwords for one account.",
        "The printer on the second floor is out of paper.",
        *(f"Asset number {number} is a laptop." for number in range(40)),
    ]
    embeddings = await client.embed_documents(texts)
    query = await client.embed_query("Someone keeps guessing a password")

    scores = [math.sumprod(query, embedding) for embedding in embeddings]
    assert scores.index(max(scores)) == 0
    assert all(math.hypot(*embedding) == pytest.approx(1) for embedding in embeddings)
    assert {len(embedding) for embedding in embeddings} == {client.dimensions}


async def test_the_real_server_refuses_text_that_is_too_long(client: EmbeddingClient) -> None:
    # Fails when the server was started without --auto-truncate=false.
    with pytest.raises(TextTooLongError):
        await client.embed_documents(["short", "word " * 40_000])
