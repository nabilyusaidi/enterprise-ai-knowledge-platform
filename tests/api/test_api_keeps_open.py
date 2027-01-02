"""Which requests keep a session open."""

import pytest
from api_clock import Clock
from app_routes import fastapi_of, start_session
from fastapi.testclient import TestClient

from knowledge_platform.api.app import create_app

MINUTE = 60
OWN = "http://127.0.0.1:8000"
OTHER_PORT = "http://127.0.0.1:8443"


def is_open_after_such_requests(method: str, headers: dict[str, str]) -> bool:
    """One request after 20 minutes, and a look after 40."""
    clock = Clock()
    app = create_app(clock=clock)

    @fastapi_of(app).api_route("/thing", methods=["GET", "HEAD", "POST"])
    def thing() -> str:
        return "done"

    cookie = start_session(app)
    client = TestClient(app, base_url=OWN)
    clock.advance(20 * MINUTE)
    assert client.request(method, "/thing", headers=cookie | headers).status_code == 200
    clock.advance(20 * MINUTE)
    return client.get("/thing", headers=cookie).status_code == 200


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({"Sec-Fetch-Site": "same-site"}, id="another port"),
        pytest.param(
            {"Sec-Fetch-Site": "same-site", "Origin": OTHER_PORT}, id="another port, with fetch"
        ),
        pytest.param({"Origin": OTHER_PORT}, id="another port, older browser"),
        pytest.param({"Sec-Fetch-Site": "cross-site"}, id="another website"),
        pytest.param({"Sec-Fetch-Site": "none", "Origin": OTHER_PORT}, id="they disagree"),
        pytest.param({}, id="nothing says where it comes from"),
    ],
)
def test_a_request_from_elsewhere_is_answered_but_does_not_keep_the_session_open(
    method: str, headers: dict[str, str]
) -> None:
    assert not is_open_after_such_requests(method, headers)


@pytest.mark.parametrize(
    ("method", "headers"),
    [
        pytest.param("GET", {"Sec-Fetch-Site": "same-origin"}, id="own page"),
        pytest.param("GET", {"Sec-Fetch-Site": "none"}, id="address typed by the person"),
        pytest.param("POST", {"Sec-Fetch-Site": "same-origin", "Origin": OWN}, id="change"),
        pytest.param("POST", {"Origin": OWN}, id="change, older browser"),
    ],
)
def test_a_request_of_our_own_page_or_of_the_person_keeps_the_session_open(
    method: str, headers: dict[str, str]
) -> None:
    assert is_open_after_such_requests(method, headers)
