import math
from collections.abc import AsyncIterator, Callable

import httpx2
import pytest
from fake_embedder import FakeEmbedder

from knowledge_platform.embedding import (
    Embedder,
    EmbeddingClient,
    EmbeddingError,
    TemporaryEmbeddingError,
    load_embedding_settings,
)

pytestmark = pytest.mark.anyio


def unreachable_client() -> Embedder:
    return EmbeddingClient(
        load_embedding_settings({}), transport=httpx2.MockTransport(lambda _: _busy())
    )


def _busy() -> httpx2.Response:
    return httpx2.Response(503, content=_nothing())


async def _nothing() -> AsyncIterator[bytes]:
    yield b""


def failing_fake() -> Embedder:
    return FakeEmbedder(error=TemporaryEmbeddingError("down"))


@pytest.mark.parametrize("make", [unreachable_client, failing_fake])
class TestTheFakeFailsLikeTheClient:
    """Both run the same checks, so a test with the fake cannot pass where the client fails."""

    async def test_one_text_in_place_of_a_list(self, make: Callable[[], Embedder]) -> None:
        with pytest.raises(TypeError):
            await make().embed_documents("abc")

    @pytest.mark.parametrize("text", ["", " \n", "\ud800"])
    async def test_a_bad_text_is_permanent_even_when_the_server_is_down(
        self, make: Callable[[], Embedder], text: str
    ) -> None:
        with pytest.raises(EmbeddingError) as documents:
            await make().embed_documents(["good", text])
        with pytest.raises(EmbeddingError) as question:
            await make().embed_query(text)

        assert type(documents.value) is type(question.value) is EmbeddingError

    async def test_a_good_text_gets_the_error_of_the_server(
        self, make: Callable[[], Embedder]
    ) -> None:
        with pytest.raises(TemporaryEmbeddingError):
            await make().embed_documents(["good"])
        with pytest.raises(TemporaryEmbeddingError):
            await make().embed_query("good")

    async def test_no_documents_never_fail(self, make: Callable[[], Embedder]) -> None:
        assert await make().embed_documents([]) == ()


async def test_the_fake_prefers_the_text_that_shares_words() -> None:
    fake = FakeEmbedder()
    embedder: Embedder = fake
    login, printer = await embedder.embed_documents(["failed login", "printer paper"])
    query = await embedder.embed_query("why did the login fail")

    assert math.sumprod(query, login) > math.sumprod(query, printer)
    assert math.hypot(*query) == pytest.approx(1)
    assert len(query) == embedder.dimensions
    assert fake.document_calls == [("failed login", "printer paper")]
    assert fake.queries == ["why did the login fail"]
