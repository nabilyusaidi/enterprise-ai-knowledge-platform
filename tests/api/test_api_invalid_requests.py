import logging
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Iterator
from http.client import HTTPConnection
from typing import Annotated, Literal
from urllib.parse import quote

import pytest
from app_routes import COOKIE, WEBSITE, fastapi_of
from fastapi import FastAPI, Header, Query, WebSocket
from fastapi.exception_handlers import (
    request_validation_exception_handler,
    websocket_request_validation_exception_handler,
)
from fastapi.exceptions import RequestValidationError, WebSocketRequestValidationError
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from starlette.routing import Mount
from starlette.types import ASGIApp
from starlette.websockets import WebSocketDisconnect

from knowledge_platform.api.app import create_app
from knowledge_platform.packs.wazuh import WazuhLogin


class ByName(BaseModel):
    kind: Literal["name"]


class ByNumber(BaseModel):
    kind: Literal["number"]


class SignIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(max_length=10)
    password: SecretStr = Field(max_length=10)
    way: Annotated[ByName | ByNumber, Field(discriminator="kind")] | None = None

    @field_validator("name")
    @classmethod
    def refuse_with_the_value(cls, value: str) -> str:
        if value.startswith("odd"):
            raise ValueError(f"{value} is odd")
        return value


@pytest.fixture
def app() -> ASGIApp:
    app = create_app()

    @fastapi_of(app).post("/sign-in-trial/{number}")
    def sign_in(
        body: SignIn,
        number: int,
        page: Annotated[int, Query()] = 1,
        x_page: Annotated[int, Header()] = 1,
    ) -> str:
        return "accepted"

    @fastapi_of(app).websocket("/live")
    async def live(socket: WebSocket, page: int) -> None:
        await socket.accept()

    return app


@pytest.fixture
def client(app: ASGIApp) -> TestClient:
    login = WazuhLogin(name="analyst", password=SecretStr(secrets.token_urlsafe(24)))
    session_id = fastapi_of(app).state.sessions.start(login).get_secret_value()
    return TestClient(app, headers={"Cookie": f"{COOKIE}={session_id}", "Origin": WEBSITE})


def send_wrong(client: TestClient, case: str, secret: str) -> Response:
    address = "/sign-in-trial/1"
    good = {"name": "analyst", "password": "short"}
    bodies = {
        "password too long": {**good, "password": secret},
        "password as the name": {**good, "name": secret},
        "password in a list": {**good, "password": [secret]},
        "password as an object": {**good, "password": {secret: secret}},
        "password in an unknown field": {**good, "passwort": secret},
        "password as the name of a field": {**good, secret: "x"},
        "password as the kind": {**good, "way": {"kind": secret}},
        "password in a message of our own": {**good, "name": f"odd{secret[:6]}"},
        "name missing": {"password": secret},
        "a list as the body": [secret],
        "text as the body": secret,
    }
    if case in bodies:
        return client.post(address, json=bodies[case])
    json_type = {"Content-Type": "application/json"}
    return {
        "broken JSON": lambda: client.post(
            address, content=f'{{"name": "a", "password": "{secret}', headers=json_type
        ),
        "broken JSON after a password": lambda: client.post(
            address, content=f'{{"password": "{secret}" "name"}}', headers=json_type
        ),
        "not text": lambda: client.post(
            address, content=b"\xff" + secret.encode(), headers=json_type
        ),
        "JSON without its type": lambda: client.post(
            address, content=f'{{"password": "{secret}"}}', headers={"Content-Type": "text/plain"}
        ),
        "a form": lambda: client.post(address, data={"password": secret}),
        "password in the query": lambda: client.post(address, params={"page": secret}, json=good),
        "password in the path": lambda: client.post(f"/sign-in-trial/{secret}", json=good),
        "password in a header": lambda: client.post(
            address, headers={"X-Page": secret}, json=good
        ),
    }[case]()


CASES = [
    "password too long",
    "password as the name",
    "password in a list",
    "password as an object",
    "password in an unknown field",
    "password as the name of a field",
    "password as the kind",
    "password in a message of our own",
    "name missing",
    "a list as the body",
    "text as the body",
    "broken JSON",
    "broken JSON after a password",
    "not text",
    "JSON without its type",
    "a form",
    "password in the query",
    "password in the path",
    "password in a header",
]


@pytest.mark.parametrize("case", CASES)
def test_neither_the_answer_nor_the_log_repeats_a_password(
    client: TestClient, caplog: pytest.LogCaptureFixture, case: str
) -> None:
    caplog.set_level(logging.DEBUG)
    # The test client logs its own requests, which a browser would not do here.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    secret = secrets.token_urlsafe(24)

    answer = send_wrong(client, case, secret)

    assert answer.status_code in {400, 422}
    everything = f"{answer.headers}{answer.text}{caplog.text}"
    # The first letters too, because a message can be cut.
    assert secret[:6] not in everything


def test_the_answer_says_which_part_is_wrong_and_why(client: TestClient) -> None:
    answer = client.post("/sign-in-trial/x?page=x", json={"name": "analyst"})

    assert answer.status_code == 422
    assert answer.json() == {
        "detail": [
            {"place": "body", "problem": "missing"},
            {"place": "path", "problem": "int_parsing"},
            {"place": "query", "problem": "int_parsing"},
        ]
    }


def test_many_wrong_fields_do_not_make_a_long_answer(client: TestClient) -> None:
    body = {"name": "a", "password": "b"} | {f"field{number}": 1 for number in range(1_000)}

    answer = client.post("/sign-in-trial/1", json=body)

    assert answer.json() == {"detail": [{"place": "body", "problem": "extra_forbidden"}]}


def test_a_refused_websocket_does_not_repeat_what_was_sent(client: TestClient) -> None:
    secret = secrets.token_urlsafe(24)

    with (
        pytest.raises(WebSocketDisconnect) as closed,
        client.websocket_connect(f"/live?page={secret}"),
    ):
        pass

    assert closed.value.code == 1008
    assert secret not in str(closed.value.reason)


def apps_in(app: FastAPI) -> Iterator[FastAPI]:
    yield app
    for route in app.routes:
        if isinstance(route, Mount) and isinstance(route.app, FastAPI):
            yield from apps_in(route.app)


def test_no_app_has_the_standard_error(app: ASGIApp) -> None:
    """A mounted FastAPI app brings its own handlers, so it needs the replacement as well."""
    for found in apps_in(fastapi_of(app)):
        handlers = found.exception_handlers
        assert handlers[RequestValidationError] is not request_validation_exception_handler
        assert (
            handlers[WebSocketRequestValidationError]
            is not websocket_request_validation_exception_handler
        )


def test_the_log_of_the_server_leaves_out_the_query() -> None:
    """The real server writes the address of each request into its log."""
    secret = secrets.token_urlsafe(24)
    command = [sys.executable, "-m", "uvicorn", "--factory", "--host", "127.0.0.1", "--port", "0"]
    with subprocess.Popen(  # noqa: S603 - fixed arguments
        [*command, "knowledge_platform.api.app:create_app"],
        env={"PATH": os.environ["PATH"], "PYTHONUNBUFFERED": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as server:
        try:
            log = ""
            while not (started := re.search(r"http://127\.0\.0\.1:(\d+)", log)):
                line = server.stdout.readline()
                assert line, f"the server stopped: {log}"
                log += line
            connection = HTTPConnection("127.0.0.1", int(started[1]), timeout=10)
            connection.request("GET", f"/no-such-address?password={quote(secret)}")
            assert connection.getresponse().status == 401
            connection.close()
        finally:
            server.terminate()
            log += server.communicate(timeout=10)[0]

    assert '"GET /no-such-address HTTP/1.1" 401' in log
    assert secret not in log
