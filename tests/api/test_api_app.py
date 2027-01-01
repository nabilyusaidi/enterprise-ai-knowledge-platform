import secrets

import pytest
from app_routes import COOKIE, fastapi_of
from fastapi import Response
from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.types import ASGIApp

from knowledge_platform.api.app import create_app
from knowledge_platform.api.settings import ApiSettingsError
from knowledge_platform.packs.wazuh import WazuhLogin

DOCS_PAGES = ("/docs", "/redoc", "/openapi.json")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


def make_client(monkeypatch: pytest.MonkeyPatch, docs: str | None = None) -> TestClient:
    if docs is None:
        monkeypatch.delenv("API_DOCS", raising=False)
    else:
        monkeypatch.setenv("API_DOCS", docs)
    return signed_in_client(create_app())


def signed_in_client(app: ASGIApp) -> TestClient:
    login = WazuhLogin(name="analyst", password=SecretStr(secrets.token_urlsafe(24)))
    session_id = fastapi_of(app).state.sessions.start(login).get_secret_value()
    return TestClient(
        app, headers={"Cookie": f"{COOKIE}={session_id}"}, raise_server_exceptions=False
    )


@pytest.mark.parametrize("path", DOCS_PAGES)
def test_the_docs_pages_are_missing_by_default(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    assert make_client(monkeypatch).get(path).status_code == 404


@pytest.mark.parametrize("path", DOCS_PAGES)
def test_the_setting_turns_the_docs_pages_on(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    assert make_client(monkeypatch, docs="on").get(path).status_code == 200


def test_a_wrong_setting_stops_the_start(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ApiSettingsError, match="API_DOCS"):
        make_client(monkeypatch, docs="maybe")


@pytest.mark.parametrize("docs", ["off", "on"])
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/health"),
        ("POST", "/health"),
        ("GET", "/unknown"),
        *(("GET", page) for page in DOCS_PAGES),
    ],
)
def test_every_answer_has_the_security_headers(
    monkeypatch: pytest.MonkeyPatch, docs: str, method: str, path: str
) -> None:
    response = make_client(monkeypatch, docs=docs).request(method, path)

    assert {name: response.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS


def test_a_crash_and_a_route_with_its_own_header_get_them_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("API_DOCS", raising=False)
    app = create_app()

    @fastapi_of(app).get("/crash")
    def crash() -> None:
        raise RuntimeError

    @fastapi_of(app).get("/cached")
    def cached(response: Response) -> None:
        response.headers["Cache-Control"] = "public"

    @fastapi_of(app).get("/capitals")
    def capitals() -> Response:
        response = Response()
        response.raw_headers.append((b"Cache-Control", b"public"))
        return response

    client = signed_in_client(app)
    answers = {path: client.get(path) for path in ("/crash", "/cached", "/capitals")}

    assert answers["/crash"].status_code == 500
    for answer in answers.values():
        # A header sent twice would show here as two values with a comma.
        assert {name: answer.headers.get(name) for name in SECURITY_HEADERS} == SECURITY_HEADERS
