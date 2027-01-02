import secrets
from collections.abc import Callable
from pathlib import Path

import pytest
from app_routes import (
    COOKIE,
    REFUSAL,
    WEBSITE,
    Address,
    fastapi_of,
    open_without_session,
    start_session,
)
from fastapi import APIRouter, FastAPI, Request, WebSocket
from fastapi.testclient import TestClient
from httpx2 import Response
from pydantic import SecretStr
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send
from starlette.websockets import WebSocketDisconnect

from knowledge_platform.api.app import create_app

HEALTH = Address("GET", "/health")
OPEN = {HEALTH, Address("POST", "/sign-in"), Address("POST", "/sign-out")}


@pytest.fixture(params=["off", "on"])
def app(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> ASGIApp:
    """The real app, without and with its docs pages."""
    monkeypatch.setenv("API_DOCS", request.param)
    return create_app()


def sign_in(app: ASGIApp, name: str = "analyst") -> str:
    return start_session(app, name)["Cookie"].removeprefix(f"{COOKIE}=")


def with_session(session_id: str) -> dict[str, str]:
    return {"Cookie": f"{COOKIE}={session_id}", "Origin": WEBSITE}


def whole_answer(answer: Response) -> tuple[int, list[tuple[str, str]], bytes]:
    return answer.status_code, sorted(answer.headers.items()), answer.content


def add_route(app: FastAPI) -> Address:
    @app.post("/new/{number}")
    def new(number: int) -> int:
        return number

    return Address("POST", "/new/1")


def add_through_nested_routers(app: FastAPI) -> Address:
    inner = APIRouter(prefix="/inner")
    outer = APIRouter(prefix="/outer")

    @inner.get("/new")
    def new() -> str:
        return "open"

    outer.include_router(inner)
    app.include_router(outer, prefix="/v1")
    return Address("GET", "/v1/outer/inner/new")


def add_mounted_fastapi(app: FastAPI) -> Address:
    mounted = FastAPI()
    add_through_nested_routers(mounted)
    app.mount("/mounted", mounted)
    return Address("GET", "/mounted/v1/outer/inner/new")


def add_mounted_docs(app: FastAPI) -> Address:
    app.mount("/mounted", FastAPI())
    return Address("GET", "/mounted/openapi.json")


def add_mounted_starlette(app: FastAPI) -> Address:
    def new(_: Request) -> PlainTextResponse:
        return PlainTextResponse("open")

    app.mount("/mounted", Starlette(routes=[Route("/new", new)]))
    return Address("GET", "/mounted/new")


def add_mounted_app_without_a_list(app: FastAPI) -> Address:
    app.mount("/mounted", PlainTextResponse("open"))
    return Address("GET", "/mounted")


def add_websocket(app: FastAPI) -> Address:
    @app.websocket("/live")
    async def live(socket: WebSocket) -> None:
        await socket.accept()

    return Address("WEBSOCKET", "/live")


def add_websocket_with_a_parameter(app: FastAPI) -> Address:
    @app.websocket("/live")
    async def live(socket: WebSocket, page: int) -> None:
        await socket.accept()

    return Address("WEBSOCKET", "/live")


def add_mount_through_a_router(app: FastAPI) -> Address:
    router = APIRouter()
    router.mount("/mounted", PlainTextResponse("open"))
    app.include_router(router, prefix="/v1")
    return Address("GET", "/v1/mounted")


WAYS_TO_ADD = [
    add_route,
    add_through_nested_routers,
    add_mounted_fastapi,
    add_mounted_docs,
    add_mounted_starlette,
    add_mounted_app_without_a_list,
    add_websocket,
    add_websocket_with_a_parameter,
    add_mount_through_a_router,
]


def test_only_the_health_check_and_signing_in_and_out_need_no_session(app: ASGIApp) -> None:
    assert open_without_session(app) == OPEN


def test_the_health_check_is_open_for_reading_only(app: ASGIApp) -> None:
    # Only GET is on the open list, so a later POST route at the same address is closed.
    assert TestClient(app).post("/health", headers={"Origin": WEBSITE}).status_code == 401


@pytest.mark.parametrize("path", ["/sign-in", "/sign-out"])
def test_signing_in_and_out_are_open_for_changes_only(app: ASGIApp, path: str) -> None:
    client = TestClient(app, follow_redirects=False)

    assert client.get(path).status_code == 401
    assert client.post(f"{path}/", headers={"Origin": WEBSITE}).status_code == 401


@pytest.mark.parametrize("add", WAYS_TO_ADD)
def test_a_new_route_is_closed_by_itself(app: ASGIApp, add: Callable[[FastAPI], Address]) -> None:
    add(fastapi_of(app))

    assert open_without_session(app) == OPEN


@pytest.mark.parametrize("add", WAYS_TO_ADD)
def test_the_check_above_finds_a_route_without_the_protection(
    add: Callable[[FastAPI], Address],
) -> None:
    unprotected = FastAPI(openapi_url=None)
    address = add(unprotected)

    assert address in open_without_session(unprotected)


def test_the_check_above_finds_a_route_put_around_the_protection(app: ASGIApp) -> None:
    around = FastAPI(openapi_url=None)
    address = add_route(around)
    around.mount("/", app)

    assert open_without_session(around) == OPEN | {address}


def test_the_check_above_stops_at_a_kind_of_route_that_it_does_not_know(tmp_path: Path) -> None:
    direct, through_router, with_host = FastAPI(), FastAPI(), FastAPI()
    direct.frontend("/", directory=tmp_path)
    router = APIRouter()
    router.frontend("/", directory=tmp_path)
    through_router.include_router(router, prefix="/v1")
    with_host.host("other.test", FastAPI())

    for app in (direct, through_router, with_host):
        with pytest.raises(AssertionError, match="does not know"):
            open_without_session(app)


@pytest.mark.parametrize("method", ["GET", "POST", "DELETE", "OPTIONS", "MADE-UP"])
def test_the_answer_does_not_show_which_addresses_exist(app: ASGIApp, method: str) -> None:
    add_route(fastapi_of(app))
    add_mounted_fastapi(fastapi_of(app))
    client = TestClient(app, follow_redirects=False)
    paths = ("/new/1", "/new/wrong", "/new/1/", "/mounted", "/docs", "/unknown", "/health/")

    answers = {path: client.request(method, path, headers={"Origin": WEBSITE}) for path in paths}

    assert {answer.status_code for answer in answers.values()} == {401}
    assert len({str(whole_answer(answer)) for answer in answers.values()}) == 1


def test_a_missing_an_unknown_and_an_ended_session_give_the_same_answer(app: ASGIApp) -> None:
    add_route(fastapi_of(app))
    client = TestClient(app)
    ended = sign_in(app)
    assert client.post("/new/1", headers=with_session(ended)).status_code == 200
    fastapi_of(app).state.sessions.end(SecretStr(ended))

    answers = [
        client.post("/new/1", headers={"Origin": WEBSITE}),
        *(
            client.post("/new/1", headers=with_session(session_id))
            for session_id in (ended, secrets.token_urlsafe(32), "", '"', "a" * 5_000)
        ),
    ]

    assert answers[0].json() == REFUSAL
    assert len({str(whole_answer(answer)) for answer in answers}) == 1


def test_a_route_gets_the_login_of_its_own_person(app: ASGIApp) -> None:
    @fastapi_of(app).get("/me")
    def me(request: Request) -> str:
        return request.state.login.name

    sessions = {name: sign_in(app, name) for name in ("first", "second")}
    client = TestClient(app)

    names = {
        name: client.get("/me", headers=with_session(session_id)).json()
        for name, session_id in sessions.items()
    }

    assert names == {"first": "first", "second": "second"}


def test_a_route_still_gets_the_state_from_outside_the_checks(app: ASGIApp) -> None:
    """The server puts there what the app made at its start."""

    @fastapi_of(app).get("/state")
    def state(request: Request) -> list[str]:
        return [request.state.made_at_start, request.state.login.name]

    async def with_state(scope: Scope, receive: Receive, send: Send) -> None:
        await app({**scope, "state": {"made_at_start": "kept"}}, receive, send)

    answer = TestClient(with_state).get("/state", headers=with_session(sign_in(app)))

    assert answer.json() == ["kept", "analyst"]


def test_a_websocket_opens_with_a_session(app: ASGIApp) -> None:
    add_websocket(fastapi_of(app))
    client = TestClient(app)

    with client.websocket_connect("/live", headers=with_session(sign_in(app))):
        pass
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/live", headers=with_session("unknown")),
    ):
        pass


def test_the_session_id_counts_only_in_its_cookie(app: ASGIApp) -> None:
    add_route(fastapi_of(app))
    session_id = sign_in(app)
    client = TestClient(app)
    origin = {"Origin": WEBSITE}
    values = {COOKIE: session_id, "session": session_id, "session_id": session_id}

    elsewhere = [
        client.post("/new/1", headers=origin, params=values),
        client.post(f"/new/{session_id}", headers=origin),
        client.post(f"/new/1;{COOKIE}={session_id}", headers=origin),
        client.post("/new/1", headers=origin, json=values),
        client.post("/new/1", headers=origin, data=values),
        client.post("/new/1", headers={**origin, **values}),
        client.post("/new/1", headers={**origin, "Authorization": f"Bearer {session_id}"}),
        client.post("/new/1", headers={**origin, "Cookie": f"session={session_id}"}),
    ]

    assert [answer.status_code for answer in elsewhere] == [401] * len(elsewhere)
    assert client.post("/new/1", headers=with_session(session_id)).status_code == 200


def test_an_unknown_address_is_said_to_be_missing_only_to_a_signed_in_person(
    app: ASGIApp,
) -> None:
    client = TestClient(app)

    assert client.get("/unknown").status_code == 401
    assert client.get("/unknown", headers=with_session(sign_in(app))).status_code == 404
