"""Stand-ins for the Wazuh indexer: one inside the test, and one that answers over TLS."""

import asyncio
import base64
import json
import ssl
import subprocess
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import httpx2
from app_routes import fastapi_of
from starlette.types import ASGIApp

from knowledge_platform.api.person_wazuh import WazuhConnection
from knowledge_platform.packs.wazuh import IndexerSettings


def login_of(header: str) -> tuple[str, str]:
    name, _, password = base64.b64decode(header.removeprefix("Basic ")).decode().partition(":")
    return name, password


class FakeWazuh(httpx2.AsyncBaseTransport):
    """Knows the passwords of some people.

    `status` makes every answer a fault, and `crash` is raised in place of an answer.
    """

    def __init__(self, passwords: Mapping[str, str]) -> None:
        self.passwords = dict(passwords)
        self.status: int | None = None
        self.is_down = False
        self.crash: Exception | None = None
        # A test that clears it holds back every answer. A request waits for the one that is here
        # when it arrives, so a new one lets only later requests through.
        self.may_answer = asyncio.Event()
        self.may_answer.set()
        self.logins: list[tuple[str, str]] = []
        self._arrived = asyncio.Event()

    async def wait_for_logins(self, number: int) -> None:
        """Until this many requests have arrived here."""
        async with asyncio.timeout(10):
            while len(self.logins) < number:
                self._arrived.clear()
                await self._arrived.wait()

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        name, password = login_of(request.headers["authorization"])
        self.logins.append((name, password))
        self._arrived.set()
        await self.may_answer.wait()
        if self.crash is not None:
            raise self.crash
        if self.is_down:
            raise httpx2.ConnectError(password, request=request)
        if self.status is not None:
            return _answer(self.status, {"error": password})
        if self.passwords.get(name) != password:
            return _answer(401, "Unauthorized")
        if request.url.path == "/_plugins/_security/authinfo":
            return _answer(200, {"user_name": name})
        return _answer(403, {})


def _answer(status: int, body: object) -> httpx2.Response:
    content = json.dumps(body).encode()

    async def parts() -> AsyncIterator[bytes]:
        yield content

    return httpx2.Response(status, content=parts())


def connect(app: ASGIApp, wazuh: httpx2.AsyncBaseTransport) -> None:
    settings = IndexerSettings(
        url="https://indexer:9200", instance="lab", certificate_authority=Path("unused.pem")
    )
    fastapi_of(app).state.wazuh = WazuhConnection(settings, transport=wazuh)


@contextmanager
def wazuh_over_tls(folder: Path, passwords: Mapping[str, str]) -> Iterator[dict[str, str]]:
    """Gives the settings that make the platform use it."""
    certificate, key = folder / "wazuh.pem", folder / "wazuh.key"
    subprocess.run(  # noqa: S603 - fixed arguments
        [  # noqa: S607
            *("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"),
            *("-subj", "/CN=wazuh.indexer", "-addext", "subjectAltName=DNS:wazuh.indexer"),
            *("-keyout", str(key), "-out", str(certificate)),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the name that the server looks for
            name, password = login_of(self.headers["authorization"])
            is_right = passwords.get(name) == password
            body = json.dumps({"user_name": name} if is_right else "Unauthorized").encode()
            self.send_response(200 if is_right else 401)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield {
                "PACK_WAZUH__INDEXER_URL": f"https://127.0.0.1:{server.server_address[1]}",
                "PACK_WAZUH__INDEXER_INSTANCE": "lab",
                "PACK_WAZUH__INDEXER_CERTIFICATE_AUTHORITY": str(certificate),
                "PACK_WAZUH__INDEXER_SERVER_NAME": "wazuh.indexer",
            }
        finally:
            server.shutdown()
