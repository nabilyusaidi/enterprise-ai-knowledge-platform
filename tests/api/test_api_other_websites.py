import pytest
from app_routes import fastapi_of, start_session
from fastapi import WebSocket
from fastapi.testclient import TestClient
from starlette.types import ASGIApp
from starlette.websockets import WebSocketDisconnect

from knowledge_platform.api.app import create_app

OWN = "http://127.0.0.1:8000"
SAME = "same-origin"

READS = ["GET", "HEAD", "OPTIONS"]
# Every other method counts as a change, also one that nobody knows.
CHANGES = ["POST", "PUT", "PATCH", "DELETE", "TRACE", "MADE-UP"]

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

    @fastapi_of(app).api_route("/thing", methods=READS + CHANGES)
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
    return start_session(app)


@pytest.mark.parametrize("method", CHANGES)
@pytest.mark.parametrize("headers", ACCEPTED)
def test_a_change_from_the_same_website_is_accepted(
    app: ASGIApp, cookie: dict[str, str], method: str, headers: dict[str, str]
) -> None:
    answer = TestClient(app, base_url=OWN).request(method, "/thing", headers=cookie | headers)

    assert answer.status_code == 200


@pytest.mark.parametrize("method", CHANGES)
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


@pytest.mark.parametrize("sites", [(SAME, "cross-site"), ("cross-site", SAME)])
def test_every_sec_fetch_site_header_counts(
    app: ASGIApp, cookie: dict[str, str], sites: tuple[str, str]
) -> None:
    headers = [*cookie.items(), ("Origin", OWN), *(("Sec-Fetch-Site", site) for site in sites)]

    assert TestClient(app, base_url=OWN).post("/thing", headers=headers).status_code == 403


def test_an_address_behind_https_is_compared_with_https(
    app: ASGIApp, cookie: dict[str, str]
) -> None:
    client = TestClient(app, base_url="https://platform.test")

    own = client.post("/thing", headers=cookie | {"Origin": "https://platform.test"})
    plain = client.post("/thing", headers=cookie | {"Origin": "http://platform.test"})

    assert (own.status_code, plain.status_code) == (200, 403)


@pytest.mark.parametrize("method", READS)
def test_reading_needs_no_origin(app: ASGIApp, cookie: dict[str, str], method: str) -> None:
    client = TestClient(app, base_url=OWN)

    # A browser sends no Origin when a person opens an address.
    assert client.request(method, "/thing", headers=cookie).status_code == 200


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


def test_a_websocket_behind_https_is_compared_with_https(
    app: ASGIApp, cookie: dict[str, str]
) -> None:
    client = TestClient(app)
    address = "wss://platform.test/live"

    with client.websocket_connect(address, headers=cookie | {"Origin": "https://platform.test"}):
        pass
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(address, headers=cookie | {"Origin": "http://platform.test"}),
    ):
        pass
