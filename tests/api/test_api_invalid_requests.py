import logging
import os
import re
import secrets
import subprocess
import sys
from http.client import HTTPConnection
from importlib.resources import files
from threading import Timer
from typing import Annotated, Literal
from urllib.parse import quote

import pytest
from app_routes import WEBSITE, apps_of, fastapi_of, start_session
from fastapi import APIRouter, FastAPI, Header, Query, WebSocket
from fastapi.exceptions import (
    RequestValidationError,
    ResponseValidationError,
    WebSocketRequestValidationError,
)
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.types import ASGIApp
from starlette.websockets import WebSocketDisconnect

from knowledge_platform.api.app import create_app
from knowledge_platform.api.invalid_requests import hide_invalid_input
from knowledge_platform.api.security_headers import SecurityHeaders

START_LIMIT_SECONDS = 30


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
    return TestClient(app, headers=start_session(app) | {"Origin": WEBSITE})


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
    # The test client logs its own requests, and those are not in the log of the platform.
    caplog.set_level(logging.WARNING, logger="httpx2")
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

    # Without a reason, so neither the session nor the website was refused.
    assert (closed.value.code, closed.value.reason) == (1008, "")


def test_an_answer_that_does_not_fit_its_model_is_not_in_the_log(
    app: ASGIApp, client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    @fastapi_of(app).post("/echo", response_model=ByName)
    def echo(body: dict[str, str]) -> dict[str, str]:
        return body

    secret = secrets.token_urlsafe(24)

    answer = client.post("/echo", json={"kind": secret})

    assert answer.status_code == 500
    assert "echo does not fit its model" in caplog.text
    assert "literal_error" in caplog.text
    assert secret not in answer.text + caplog.text


def has_standard_errors(app: ASGIApp) -> bool:
    """A mounted FastAPI app brings its own handlers, so it needs the replacement as well."""
    replaced = FastAPI()
    hide_invalid_input(replaced)
    kinds = (RequestValidationError, ResponseValidationError, WebSocketRequestValidationError)
    return any(
        found.exception_handlers.get(kind) is not replaced.exception_handlers[kind]
        for _, found in apps_of(app)
        if isinstance(found, FastAPI)
        for kind in kinds
    )


def test_no_app_has_the_standard_errors(app: ASGIApp) -> None:
    assert not has_standard_errors(app)


def test_the_check_above_finds_a_mounted_app_with_them() -> None:
    def mount_through_a_router(app: FastAPI, mounted: FastAPI) -> None:
        router = APIRouter()
        router.mount("/mounted", mounted)
        app.include_router(router)

    for mount in (
        lambda app, mounted: app.mount("/mounted", mounted),
        lambda app, mounted: app.mount("/mounted", SecurityHeaders(mounted)),
        lambda app, mounted: app.mount("/a", Starlette(routes=[Mount("/b", mounted)])),
        mount_through_a_router,
    ):
        app, mounted = FastAPI(), FastAPI()
        hide_invalid_input(app)
        mount(app, mounted)
        assert has_standard_errors(app)
        hide_invalid_input(mounted)
        assert not has_standard_errors(app)


def test_the_address_of_a_websocket_is_logged_without_its_query(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """uvicorn has no websocket library here, so this writes the line that it would write."""
    create_app()
    caplog.set_level(logging.INFO)
    logger = logging.getLogger("uvicorn.error")

    logger.info('%s - "WebSocket %s" 403', "127.0.0.1:1", "/live?password=secret")

    assert caplog.messages == ['127.0.0.1:1 - "WebSocket /live" 403']


def test_an_error_message_of_the_server_keeps_its_question_mark(
    caplog: pytest.LogCaptureFixture,
) -> None:
    create_app()
    logger = logging.getLogger("uvicorn.error")

    logger.error("Error loading ASGI app factory: %s", "is /etc/app?x=1 there? no")
    logger.error("ASGI callable should return None, but returned '%s'.", "/a?b")

    assert caplog.messages == [
        "Error loading ASGI app factory: is /etc/app?x=1 there? no",
        "ASGI callable should return None, but returned '/a?b'.",
    ]


def test_uvicorn_logs_the_address_of_a_websocket_only_in_the_known_form() -> None:
    """The filter knows these lines by their text, so an update must not change it unnoticed."""
    folder = files("uvicorn") / "protocols" / "websockets"
    code = [file.read_text() for file in folder.iterdir() if file.name.endswith("_impl.py")]
    known = re.compile(
        r"""'%s - "WebSocket %s" [^']*',\s+get_client_addr\(self\.scope\),"""
        r"""\s+get_path_with_query_string\(self\.scope\)"""
    )

    for text in code:
        assert len(known.findall(text)) == text.count("get_path_with_query_string(") > 0
    assert code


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
        # Without it, a server that never says it has started would hold up the tests for ever.
        stop = Timer(START_LIMIT_SECONDS, server.kill)
        stop.start()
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
            stop.cancel()
            server.terminate()
            log += server.communicate(timeout=10)[0]

    assert '"GET /no-such-address HTTP/1.1" 401' in log
    assert secret not in log
