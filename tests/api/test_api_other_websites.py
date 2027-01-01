import secrets

import pytest
from app_routes import COOKIE, fastapi_of
from fastapi import WebSocket
from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.types import ASGIApp
from starlette.websockets import WebSocketDisconnect

from knowledge_platform.api.app import create_app
from knowledge_platform.packs.wazuh import WazuhLogin

OWN = "http://127.0.0.1:8000"
SAME = "same-origin"

ACCEPTED = [
    pytest.param({"Origin": OWN}, id="same website, older browser or no https"),
    pytest.param({"Origin": OWN, "Sec-Fetch-Site": SAME}, id="same website"),
    pytest.param({"Sec-Fetch-Site": SAME}, id="same website, without Origin"),
]
REFUSED = [
    pytest.param({}, id="both missing"),
    pytest.param({"Origin": "https://other.test"}, id="another website"),
    pytest.param({"Origin": "http://127.0.0.1:8443"}, id="another port"),
    pytest.param({"Origin": "http://127.0.0.1"}, id="no port"),
    pytest.param({"Origin": "https://127.0.0.1:8000"}, id="another scheme"),
    pytest.param({"Origin": "http://localhost:8000"}, id="another name of this machine"),
    pytest.param({"Origin": "http://127.0.0.1:8000.other.test"}, id="own address as a start"),
    pytest.param({"Origin": "http://other.test/127.0.0.1:8000"}, id="own address as an end"),
    pytest.param({"Origin": "null"}, id="null"),
    pytest.param({"Origin": ""}, id="empty"),
    pytest.param({"Origin": "null", "Sec-Fetch-Site": SAME}, id="null, said to be the same"),
    pytest.param({"Origin": "https://other.test", "Sec-Fetch-Site": SAME}, id="they disagree"),
    *(
        pytest.param(
            {"Origin": OWN, "Sec-Fetch-Site": site}, id=f"own Origin but {site or 'empty'}"
        )
        for site in ("cross-site", "same-site", "none", "")
    ),
]


@pytest.fixture
def app() -> ASGIApp:
    app = create_app()

    @fastapi_of(app).api_route("/thing", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def thing() -> str:
        changes.append("changed")
        return "done"

    @fastapi_of(app).websocket("/live")
    async def live(socket: WebSocket) -> None:
        await socket.accept()

    changes: list[str] = []
    fastapi_of(app).state.changes = changes
    return app


@pytest.fixture
def cookie(app: ASGIApp) -> dict[str, str]:
    login = WazuhLogin(name="analyst", password=SecretStr(secrets.token_urlsafe(24)))
    session_id = fastapi_of(app).state.sessions.start(login)
    return {"Cookie": f"{COOKIE}={session_id.get_secret_value()}"}


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("headers", ACCEPTED)
def test_a_change_from_the_same_website_is_accepted(
    app: ASGIApp, cookie: dict[str, str], method: str, headers: dict[str, str]
) -> None:
    answer = TestClient(app, base_url=OWN).request(method, "/thing", headers=cookie | headers)

    assert answer.status_code == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("headers", REFUSED)
def test_a_change_from_anywhere_else_is_refused(
    app: ASGIApp, cookie: dict[str, str], method: str, headers: dict[str, str]
) -> None:
    answer = TestClient(app, base_url=OWN).request(method, "/thing", headers=cookie | headers)

    assert answer.status_code == 403
    assert answer.json() == {"detail": "This request did not come from the platform's own page."}
    assert fastapi_of(app).state.changes == []


def test_two_origins_are_refused(app: ASGIApp, cookie: dict[str, str]) -> None:
    headers = [*cookie.items(), ("Origin", OWN), ("Origin", "https://other.test")]

    assert TestClient(app, base_url=OWN).post("/thing", headers=headers).status_code == 403


def test_an_address_behind_https_is_compared_with_https(
    app: ASGIApp, cookie: dict[str, str]
) -> None:
    client = TestClient(app, base_url="https://platform.test")

    own = client.post("/thing", headers=cookie | {"Origin": "https://platform.test"})
    plain = client.post("/thing", headers=cookie | {"Origin": "http://platform.test"})

    assert (own.status_code, plain.status_code) == (200, 403)


def test_reading_needs_no_origin(app: ASGIApp, cookie: dict[str, str]) -> None:
    client = TestClient(app, base_url=OWN)

    # A browser sends no Origin when a person opens an address.
    assert client.get("/thing", headers=cookie).status_code == 200


def test_the_open_list_does_not_switch_the_check_off(app: ASGIApp) -> None:
    answer = TestClient(app, base_url=OWN).post("/health", headers={"Origin": "null"})

    assert answer.status_code == 403


@pytest.mark.parametrize("headers", REFUSED)
def test_a_websocket_from_anywhere_else_is_refused(
    app: ASGIApp, cookie: dict[str, str], headers: dict[str, str]
) -> None:
    client = TestClient(app, base_url=OWN)

    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/live", headers=cookie | {"Host": "127.0.0.1:8000"} | headers),
    ):
        pass


def test_a_websocket_from_the_same_website_is_accepted(
    app: ASGIApp, cookie: dict[str, str]
) -> None:
    client = TestClient(app, base_url=OWN)
    headers = cookie | {"Host": "127.0.0.1:8000", "Origin": OWN}

    with client.websocket_connect("/live", headers=headers):
        pass
