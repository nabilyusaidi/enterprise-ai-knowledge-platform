"""A small server that speaks the part of vLLM's API that we use. There is no model in it.

Like vLLM, it refuses a model it does not serve, and ignores a field it does not know.
"""

import json
import ssl
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import NamedTuple

from knowledge_platform.agent.model_settings import ModelSettings

MODEL, VERSION = "Qwen/Qwen3-8B-AWQ", "0123456789abcdef0123456789abcdef01234567"
SERVED_NAME = f"{MODEL}@{VERSION}"


class Request(NamedTuple):
    path: str
    headers: Mapping[str, str]
    body: dict

    @property
    def instructions(self) -> str:
        return self.body["messages"][0]["content"]

    @property
    def data_as_sent(self) -> str:
        return self.body["messages"][1]["content"]

    @property
    def data(self) -> dict:
        return json.loads(self.data_as_sent)["untrusted_data"]


class Reply(NamedTuple):
    """`parts` are sent one by one, with `pause` seconds before each."""

    status: int = 200
    parts: Iterable[bytes] = ()
    headers: Mapping[str, str] = {}
    pause: float = 0


type Answer = Callable[[Request], Reply]


def completion(content: object, **changes: object) -> dict:
    """The body of an answer, in the form of vLLM 0.36.0."""
    message = {"role": "assistant", "content": content, "tool_calls": []}
    choice = {"index": 0, "message": message, "finish_reason": "stop", "logprobs": None}
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": SERVED_NAME,
        "choices": [choice | changes],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


def sends(body: object, **more: object) -> Answer:
    return lambda _request: Reply(parts=(json.dumps(body).encode(),), **more)


def statement(text: str, *sources: str) -> dict:
    return {"text": text, "sources": sources}


def writes(*statements: dict) -> Answer:
    """A model that writes these statements, whatever it is asked."""
    return sends(completion(json.dumps({"claims": statements})))


class StandIn:
    def __init__(self, answer: Answer, certificate: ssl.SSLContext | None) -> None:
        self.answer = answer
        self.requests: list[Request] = []
        self.bytes_sent = 0
        stand_in = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the name is given by the library
                length = int(self.headers["content-length"])
                request = Request(
                    self.path, dict(self.headers), json.loads(self.rfile.read(length))
                )
                stand_in.requests.append(request)
                reply = stand_in.reply_to(request)
                self.send_response(reply.status)
                for name, value in reply.headers.items():
                    self.send_header(name, value)
                self.end_headers()
                for part in reply.parts:
                    time.sleep(reply.pause)
                    self.wfile.write(part)
                    stand_in.bytes_sent += len(part)

            def log_message(self, *_: object) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, *_: object) -> None:
                """A client that hangs up is part of these tests."""

        self.server = Server(("127.0.0.1", 0), Handler)
        if certificate is not None:
            self.server.socket = certificate.wrap_socket(self.server.socket, server_side=True)
        scheme = "http" if certificate is None else "https"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_port}"

    def reply_to(self, request: Request) -> Reply:
        if request.path != "/v1/chat/completions" or request.body["model"] != SERVED_NAME:
            error = {
                "message": f"The model `{request.body['model']}` does not exist.",
                "code": 404,
            }
            return Reply(404, (json.dumps({"error": error}).encode(),))
        return self.answer(request)

    def settings(self, **changes: object) -> ModelSettings:
        return ModelSettings(**({"url": self.url, "name": MODEL, "version": VERSION} | changes))


@contextmanager
def stand_in_server(
    answer: Answer, *, certificate: ssl.SSLContext | None = None
) -> Iterator[StandIn]:
    stand_in = StandIn(answer, certificate)
    thread = Thread(target=stand_in.server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield stand_in
    finally:
        stand_in.server.shutdown()
        thread.join()
        stand_in.server.server_close()
