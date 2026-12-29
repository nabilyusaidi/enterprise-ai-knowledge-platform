"""The client against a made-up server, which answers in the format of the real one."""

import asyncio
import gzip
import json
import logging
import math
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable

import httpx2
import pytest

from knowledge_platform.embedding import (
    EmbeddingClient,
    EmbeddingError,
    TemporaryEmbeddingError,
    TextTooLongError,
    load_embedding_settings,
)

pytestmark = pytest.mark.anyio

MODEL = "Qwen/Qwen3-Embedding-0.6B"
SIZE = 1024
SECRET = "private-document-text"  # noqa: S105 - stands for text that must not be shown


def assert_holds_no_text(error: BaseException) -> None:
    """`raise ... from None` only hides the first error, which still holds the request."""
    assert SECRET not in str(error)
    assert error.__cause__ is None
    assert error.__context__ is None


def vector(first: float, second: float = 0.0) -> list[float]:
    return [first, second, *[0.0] * (SIZE - 2)]


def answer(*vectors: object, model: object = MODEL) -> dict[str, object]:
    data = [
        {"object": "embedding", "index": index, "embedding": item}
        for index, item in enumerate(vectors)
    ]
    return {"object": "list", "data": data, "model": model, "usage": {"total_tokens": 1}}


class Server:
    """Remembers every request. By default the embedding of a text points to its length."""

    def __init__(self, reply: Callable[[list[str]], httpx2.Response] | None = None) -> None:
        self.requests: list[httpx2.Request] = []
        self.inputs: list[list[str]] = []
        self._reply = reply

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        texts = json.loads(request.content)["input"]
        self.inputs.append(texts)
        if self._reply:
            return self._reply(texts)
        return httpx2.Response(200, json=answer(*(vector(len(text), 1) for text in texts)))


def streamed(response: httpx2.Response) -> httpx2.Response:
    """The same answer, not read yet, as it comes from a real connection."""
    if not response.is_stream_consumed:
        return response

    async def body() -> AsyncIterator[bytes]:
        yield response.content

    return httpx2.Response(response.status_code, headers=response.headers, content=body())


def client_for(
    reply: Callable[[httpx2.Request], httpx2.Response], **environment: str
) -> EmbeddingClient:
    settings = load_embedding_settings({"EMBEDDINGS_URL": "http://server", **environment})
    return EmbeddingClient(settings, transport=httpx2.MockTransport(lambda r: streamed(reply(r))))


def always(response: httpx2.Response) -> Server:
    return Server(lambda _: response)


async def test_sends_documents_as_they_are_and_a_query_with_the_prefix() -> None:
    server = Server()
    async with client_for(server) as client:
        await client.embed_documents(["failed login"])
        await client.embed_query("who logged in?")

    prefix = (
        "Instruct: Given a web search query, retrieve relevant passages that answer the query\n"
        "Query:"
    )
    assert server.inputs == [["failed login"], [f"{prefix}who logged in?"]]
    assert {str(request.url) for request in server.requests} == {"http://server/v1/embeddings"}
    assert json.loads(server.requests[0].content)["model"] == MODEL


async def test_splits_documents_into_batches_and_keeps_their_order() -> None:
    server = Server()
    texts = ["x" * length for length in range(1, 8)]
    async with client_for(server, EMBEDDINGS_BATCH_SIZE="3") as client:
        embeddings = await client.embed_documents(texts)

    assert [len(batch) for batch in server.inputs] == [3, 3, 1]
    assert [round(first / second) for first, second, *_ in embeddings] == list(range(1, 8))


async def test_a_batch_stays_below_the_size_the_server_accepts() -> None:
    server = Server()
    # Each letter takes three bytes, so counting letters would not be enough.
    texts = ["\u20ac" * 300_000] * 5
    async with client_for(server) as client:
        await client.embed_documents(texts)

    assert [len(batch) for batch in server.inputs] == [2, 2, 1]
    assert all(len(request.content) <= 2_000_000 for request in server.requests)


async def test_a_text_larger_than_a_whole_request_is_too_long() -> None:
    server = Server()
    async with client_for(server) as client:
        with pytest.raises(TextTooLongError, match="text 2 of 2"):
            await client.embed_documents(["short", "x" * 2_000_000])

    assert server.requests == []


async def test_a_question_larger_than_a_whole_request_is_too_long() -> None:
    server = Server()
    async with client_for(server) as client:
        with pytest.raises(TextTooLongError, match="the question"):
            await client.embed_query("x" * 2_000_000)

    assert server.requests == []


@pytest.mark.parametrize("bad", [" ", "\ud800", "x" * 2_000_000])
async def test_checks_every_text_before_it_sends_the_first_batch(bad: str) -> None:
    server = Server()
    async with client_for(server, EMBEDDINGS_BATCH_SIZE="1") as client:
        with pytest.raises(EmbeddingError, match="text 3 of 3"):
            await client.embed_documents(["a", "b", bad])

    assert server.requests == []


async def test_a_list_that_changes_during_the_call_does_not_mix_up_the_texts() -> None:
    texts = ["x", "xx", "xxx"]

    def reply(batch: list[str]) -> httpx2.Response:
        texts.insert(0, "a new text")
        return httpx2.Response(200, json=answer(*(vector(len(text), 1) for text in batch)))

    async with client_for(Server(reply), EMBEDDINGS_BATCH_SIZE="1") as client:
        embeddings = await client.embed_documents(texts)

    assert [round(first / second) for first, second, *_ in embeddings] == [1, 2, 3]


async def test_no_documents_need_no_request() -> None:
    server = Server()
    async with client_for(server) as client:
        assert await client.embed_documents([]) == ()

    assert server.requests == []


@pytest.mark.parametrize("empty", ["", " \n"])
async def test_refuses_an_empty_text(empty: str) -> None:
    server = Server()
    async with client_for(server) as client:
        with pytest.raises(EmbeddingError, match="text 2 of 2 is empty"):
            await client.embed_documents(["text", empty])
        # The prefix would hide this from the server.
        with pytest.raises(EmbeddingError, match="is empty"):
            await client.embed_query(empty)

    assert server.requests == []


async def test_refuses_one_text_in_place_of_a_list() -> None:
    async with client_for(Server()) as client:
        with pytest.raises(TypeError):
            await client.embed_documents("each letter would become a text")


async def test_refuses_text_that_is_not_valid_unicode() -> None:
    async with client_for(Server()) as client:
        with pytest.raises(EmbeddingError, match="text 1 of 1") as caught:
            await client.embed_documents([SECRET + "\ud800"])

    assert_holds_no_text(caught.value)


async def test_every_embedding_gets_length_one() -> None:
    async with client_for(always(httpx2.Response(200, json=answer(vector(3, 4))))) as client:
        embedding = await client.embed_query("text")

    assert embedding[:2] == pytest.approx((0.6, 0.8))
    assert math.hypot(*embedding) == pytest.approx(1)
    assert len(embedding) == client.dimensions == SIZE


async def test_puts_embeddings_in_the_order_of_their_index() -> None:
    mixed = answer(vector(1), vector(0, 1))
    mixed["data"] = list(reversed(mixed["data"]))  # type: ignore[call-overload]
    async with client_for(always(httpx2.Response(200, json=mixed))) as client:
        first, second = await client.embed_documents(["a", "b"])

    assert first[0] == 1
    assert second[1] == 1


def with_indexes(*indexes: object) -> dict[str, object]:
    data = [{"index": index, "embedding": vector(1)} for index in indexes]
    return {"data": data, "model": MODEL}


@pytest.mark.parametrize(
    "body",
    [
        answer(vector(1)),
        answer(vector(1), vector(1), vector(1)),
        answer(),
        with_indexes(0, 0),
        with_indexes(1, 2),
        with_indexes(0, -1),
        answer(vector(1), vector(1)[:-1]),
        answer(vector(1), [*vector(1), 0.0]),
        answer(vector(1), []),
        answer(vector(1), vector(0)),
        answer(vector(1), vector(1.7e308, 1.7e308)),
        answer(vector(1), vector(math.nan)),
        answer(vector(1), vector(math.inf)),
        answer(vector(1), ["1", *vector(1)[1:]]),
        answer(vector(1), [None, *vector(1)[1:]]),
        answer(vector(1), "AACAPw=="),
        answer(vector(1), vector(1), model="another/model"),
        answer(vector(1), vector(1), model=None),
        {"data": [], "error": SECRET},
        [],
    ],
)
async def test_refuses_an_answer_that_does_not_fit(body: object) -> None:
    # json.dumps writes NaN and Infinity, which a strict JSON writer refuses.
    async with client_for(always(httpx2.Response(200, content=json.dumps(body)))) as client:
        with pytest.raises(EmbeddingError) as caught:
            await client.embed_documents(["a", "b"])

    assert type(caught.value) is EmbeddingError
    assert_holds_no_text(caught.value)


@pytest.mark.parametrize("content", [f"<html>{SECRET}</html>", "", "\xff"])
async def test_refuses_an_answer_that_is_not_json(content: str) -> None:
    response = httpx2.Response(200, content=content.encode("latin-1"))
    async with client_for(always(response)) as client:
        with pytest.raises(EmbeddingError) as caught:
            await client.embed_query("text")

    assert type(caught.value) is EmbeddingError
    assert_holds_no_text(caught.value)


async def test_stops_reading_an_answer_that_is_far_too_large() -> None:
    sent = 0

    async def far_too_much() -> AsyncIterator[bytes]:
        nonlocal sent
        # It ends, so that a broken limit fails this test and does not fill the memory.
        for _ in range(1_000):
            sent += 1
            yield b" " * 10_000

    async with client_for(lambda _: httpx2.Response(200, content=far_too_much())) as client:
        with pytest.raises(EmbeddingError, match="too large"):
            await client.embed_query("text")

    assert sent < 100


async def test_asks_for_an_answer_that_is_not_compressed() -> None:
    server = Server()
    async with client_for(server) as client:
        await client.embed_query("text")

    assert server.requests[0].headers["accept-encoding"] == "identity"


class CompressedAnswer:
    """A server that compresses although it was asked not to. Counts the parts it had to send."""

    def __init__(self, status: int, encoding: str) -> None:
        self.parts_sent = 0
        self._status = status
        self._encoding = encoding

    def __call__(self, _: httpx2.Request) -> httpx2.Response:
        async def body() -> AsyncIterator[bytes]:
            self.parts_sent += 1
            yield gzip.compress(json.dumps(answer(vector(1))).encode())

        headers = {"content-encoding": self._encoding}
        return httpx2.Response(self._status, headers=headers, content=body())


@pytest.mark.parametrize(
    "encoding", ["gzip", "GZIP", "deflate", "br", "zstd", "unknown", "identity, gzip"]
)
async def test_refuses_a_compressed_answer_without_reading_it(encoding: str) -> None:
    server = CompressedAnswer(200, encoding)
    async with client_for(server) as client:
        with pytest.raises(EmbeddingError, match="compressed") as caught:
            await client.embed_query("text")

    assert type(caught.value) is EmbeddingError
    assert server.parts_sent == 0


@pytest.mark.parametrize(
    ("status", "kind"), [(503, TemporaryEmbeddingError), (404, EmbeddingError)]
)
async def test_a_compressed_error_page_keeps_the_meaning_of_its_status(
    status: int, kind: type[EmbeddingError]
) -> None:
    server = CompressedAnswer(status, "gzip")
    async with client_for(server) as client:
        with pytest.raises(EmbeddingError, match=str(status)) as caught:
            await client.embed_query("text")

    assert type(caught.value) is kind
    assert server.parts_sent == 0


@pytest.mark.parametrize(
    ("status", "kind"), [(200, EmbeddingError), (503, TemporaryEmbeddingError)]
)
async def test_layers_of_compression_cannot_hold_up_the_process(
    status: int, kind: type[EmbeddingError]
) -> None:
    # A few hundred bytes. Unpacked they are zeros after the end of an inner stream, which take
    # seconds in one step that no time limit can interrupt.
    content = gzip.compress(gzip.compress(gzip.compress(b"") + bytes(100_000_000), 1))

    async def body() -> AsyncIterator[bytes]:
        yield content

    headers = {"content-encoding": "gzip, gzip, gzip"}
    response = httpx2.Response(status, headers=headers, content=body())
    async with client_for(lambda _: response) as client:
        start = time.perf_counter()
        with pytest.raises(EmbeddingError) as caught:
            await client.embed_query("text")
        seconds = time.perf_counter() - start

    assert type(caught.value) is kind
    assert seconds < 0.5


async def test_the_server_cannot_write_text_into_our_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readline()
        writer.write(f"HTTP/1.1 503 {SECRET}\r\ncontent-length: 0\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    caplog.set_level(logging.DEBUG)
    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        async with EmbeddingClient(load_embedding_settings({"EMBEDDINGS_URL": url})) as client:
            with pytest.raises(TemporaryEmbeddingError):
                await client.embed_query("text")

    assert SECRET not in caplog.text


@pytest.mark.parametrize(
    "item", ["{}", '{"index":0,"embedding":[]}', '{"index":0,"embedding":[%s]}']
)
def test_a_wrong_answer_does_not_fill_the_memory(item: str) -> None:
    """In a process of its own, because the peak of this one covers every test."""
    code = """
import sys
from pathlib import Path
from knowledge_platform.embedding import EmbeddingError
from knowledge_platform.embedding.client import _read_answer
def peak():
    # Not getrusage: a new process starts there with the peak of the one that started it.
    lines = Path("/proc/self/status").read_text().splitlines()
    return next(int(line.split()[1]) for line in lines if line.startswith("VmHWM"))
item = sys.argv[1]
size = 1_100_000
if "%s" in item:
    body = item % ",".join(['""'] * (size // 3))
else:
    body = ",".join([item] * (size // (len(item) + 1)))
body = ('{"model":"m","data":[' + body + "]}").encode()
before = peak()
try:
    _read_answer(body)
except EmbeddingError:
    pass
print((peak() - before) // 1024)
"""
    result = subprocess.run(  # noqa: S603 - runs the code above
        [sys.executable, "-c", code, item], capture_output=True, text=True, timeout=30, check=True
    )
    assert int(result.stdout) < 50, "MB"


async def test_an_answer_marked_as_not_compressed_is_read() -> None:
    response = httpx2.Response(
        200, json=answer(vector(1)), headers={"content-encoding": "Identity"}
    )
    async with client_for(always(response)) as client:
        assert (await client.embed_query("text"))[0] == 1


@pytest.mark.parametrize("status", [413, 422])
@pytest.mark.parametrize(
    "message",
    [
        "`inputs` must have less than 32768 tokens. Given: 40000",
        "`inputs` must have less than 8192000 characters. Given: 9000000",
    ],
)
async def test_text_that_is_too_long_has_its_own_error(message: str, status: int) -> None:
    body = {"message": message, "code": status, "type": "Validation"}
    async with client_for(always(httpx2.Response(status, json=body))) as client:
        with pytest.raises(TextTooLongError, match="texts 1 to 2 of 2"):
            await client.embed_documents(["a", "b"])


@pytest.mark.parametrize("status", [408, 424, 429, 500, 502, 503, 504])
async def test_a_busy_or_broken_server_is_worth_another_try(status: int) -> None:
    async with client_for(always(httpx2.Response(status, text=SECRET))) as client:
        with pytest.raises(TemporaryEmbeddingError, match=str(status)) as caught:
            await client.embed_query("text")

    assert_holds_no_text(caught.value)


@pytest.mark.parametrize("status", [302, 400, 401, 404, 413, 422])
async def test_a_refused_request_is_not_worth_another_try(status: int) -> None:
    server = always(httpx2.Response(status, text=SECRET, headers={"location": "http://other"}))
    async with client_for(server) as client:
        with pytest.raises(EmbeddingError, match=str(status)) as caught:
            await client.embed_query("text")

    assert type(caught.value) is EmbeddingError
    assert_holds_no_text(caught.value)
    assert len(server.requests) == 1


async def test_a_large_error_page_does_not_hide_the_status() -> None:
    async with client_for(always(httpx2.Response(502, text="x" * 200_000))) as client:
        with pytest.raises(TemporaryEmbeddingError, match="502"):
            await client.embed_query("text")


@pytest.mark.parametrize("broken_by", ["closed connection", "time limit"])
@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (200, TemporaryEmbeddingError),
        (401, EmbeddingError),
        (404, EmbeddingError),
        # The message that says "too long" is lost.
        (413, EmbeddingError),
        (422, EmbeddingError),
        (429, TemporaryEmbeddingError),
        (503, TemporaryEmbeddingError),
    ],
)
async def test_the_status_decides_when_the_rest_of_the_answer_is_lost(
    status: int, kind: type[EmbeddingError], broken_by: str
) -> None:
    finished = asyncio.Event()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(f"HTTP/1.1 {status} X\r\ncontent-length: 100\r\n\r\n{{}}".encode())
        await writer.drain()
        if broken_by == "time limit":
            await finished.wait()
        writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        settings = load_embedding_settings(
            {
                "EMBEDDINGS_URL": f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}",
                "EMBEDDINGS_TIMEOUT_SECONDS": "1",
            }
        )
        try:
            async with EmbeddingClient(settings) as client:
                with pytest.raises(EmbeddingError) as caught:
                    await client.embed_query("text")
        finally:
            finished.set()

    assert type(caught.value) is kind
    assert status == 200 or str(status) in str(caught.value)
    assert_holds_no_text(caught.value)


async def test_a_failed_batch_fails_the_whole_call() -> None:
    def reply(texts: list[str]) -> httpx2.Response:
        if texts == ["b"]:
            return httpx2.Response(503)
        return httpx2.Response(200, json=answer(vector(1)))

    async with client_for(Server(reply), EMBEDDINGS_BATCH_SIZE="1") as client:
        with pytest.raises(TemporaryEmbeddingError):
            await client.embed_documents(["a", "b", "c"])


async def test_a_refused_connection_is_worth_another_try() -> None:
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        # Bound but not listening, so every connection is refused.
        url = f"http://127.0.0.1:{free.getsockname()[1]}"
        async with EmbeddingClient(load_embedding_settings({"EMBEDDINGS_URL": url})) as client:
            with pytest.raises(TemporaryEmbeddingError, match="ConnectError") as caught:
                await client.embed_query("text")
    assert_holds_no_text(caught.value)


async def test_a_lost_connection_is_worth_another_try() -> None:
    def lost(_: httpx2.Request) -> httpx2.Response:
        raise httpx2.RemoteProtocolError(SECRET)

    async with client_for(lost) as client:
        with pytest.raises(TemporaryEmbeddingError) as caught:
            await client.embed_query("text")

    assert_holds_no_text(caught.value)


async def test_the_time_limit_covers_a_whole_request() -> None:
    async def slowly() -> AsyncIterator[bytes]:
        # Each piece comes in time, so a limit per read would never end this.
        while True:
            await asyncio.sleep(0.2)
            yield b" "

    server = lambda _: httpx2.Response(200, content=slowly())  # noqa: E731
    async with client_for(server, EMBEDDINGS_TIMEOUT_SECONDS="1") as client:
        async with asyncio.timeout(5):
            with pytest.raises(TemporaryEmbeddingError, match="1 second") as caught:
                await client.embed_query("text")
    assert_holds_no_text(caught.value)


async def test_a_cancelled_call_stays_cancelled() -> None:
    started = asyncio.Event()

    async def silent() -> AsyncIterator[bytes]:
        started.set()
        await asyncio.sleep(60)
        yield b""

    async with client_for(lambda _: httpx2.Response(200, content=silent())) as client:
        call = asyncio.create_task(client.embed_query("text"))
        await started.wait()
        call.cancel()
        # The worker stops by cancelling. An error in its place would start another try.
        with pytest.raises(asyncio.CancelledError):
            await call


async def test_closing_the_embedder_closes_its_connections() -> None:
    class Connections(httpx2.MockTransport):
        closed = 0

        async def aclose(self) -> None:
            self.closed += 1

    direct, in_block = Connections(Server()), Connections(Server())
    settings = load_embedding_settings({})
    await EmbeddingClient(settings, transport=direct).aclose()
    async with EmbeddingClient(settings, transport=in_block):
        assert in_block.closed == 0

    assert (direct.closed, in_block.closed) == (1, 1)


async def test_a_proxy_from_the_environment_never_sees_the_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    received = bytearray()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        received.extend(await reader.readline())
        writer.write(b"HTTP/1.1 503 Busy\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        async with EmbeddingClient(load_embedding_settings({"EMBEDDINGS_URL": url})) as client:
            with pytest.raises(TemporaryEmbeddingError, match="503"):
                await client.embed_query("text")

    assert received == b"POST /v1/embeddings HTTP/1.1\r\n"
