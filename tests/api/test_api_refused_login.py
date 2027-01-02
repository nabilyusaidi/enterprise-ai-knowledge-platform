"""What happens when Wazuh refuses a login that it accepted at the sign-in."""

import asyncio
import secrets
from typing import Annotated

import httpx2
import pytest
from app_routes import COOKIE, REFUSAL, WEBSITE, fastapi_of
from fake_wazuh import FakeWazuh, connect
from fastapi import Depends
from fastapi.testclient import TestClient
from starlette.types import ASGIApp

from knowledge_platform.api.app import create_app
from knowledge_platform.api.person_wazuh import person_indexer
from knowledge_platform.core import RetrievalError
from knowledge_platform.packs.wazuh import Indexer

SEARCH = {"query": {"match_all": {}}, "size": 1}


@pytest.fixture
def wazuh() -> FakeWazuh:
    return FakeWazuh({"analyst": secrets.token_urlsafe(24)})


@pytest.fixture
def app(wazuh: FakeWazuh) -> ASGIApp:
    app = create_app()
    connect(app, wazuh)

    @fastapi_of(app).get("/search")
    async def search(indexer: Annotated[Indexer, Depends(person_indexer)]) -> None:
        await indexer.search(SEARCH)

    @fastapi_of(app).get("/checklist")
    async def checklist(indexer: Annotated[Indexer, Depends(person_indexer)]) -> str:
        """Like the checks on an alert, which turn a failed search into a result."""
        try:
            await indexer.search(SEARCH)
        except RetrievalError as error:
            return str(error)
        return "found"

    return app


@pytest.fixture
def client(app: ASGIApp) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def sign_in(client: TestClient, wazuh: FakeWazuh) -> dict[str, str]:
    answer = client.post(
        "/sign-in",
        json={"name": "analyst", "password": wazuh.passwords["analyst"]},
        headers={"Origin": WEBSITE},
    )
    assert answer.status_code == 204
    return {"Cookie": answer.headers["Set-Cookie"].partition(";")[0]}


def is_over(answer: httpx2.Response) -> bool:
    return answer.status_code == 401 and answer.json() == REFUSAL


def test_a_changed_password_ends_the_session(client: TestClient, wazuh: FakeWazuh) -> None:
    cookie, other = sign_in(client, wazuh), sign_in(client, wazuh)
    old = wazuh.passwords["analyst"]
    wazuh.passwords["analyst"] = "changed"

    answer = client.get("/search", headers=cookie)

    assert answer.status_code == 401
    assert answer.json() == {"detail": "Wazuh no longer accepts this login. Sign in again."}
    assert old not in f"{answer.headers}{answer.text}"
    assert is_over(client.get("/no-such-address", headers=cookie))
    # Another session ends at its own next question to Wazuh.
    assert client.get("/no-such-address", headers=other).status_code == 404


@pytest.mark.anyio
async def test_a_slow_answer_to_an_old_request_leaves_the_new_sign_in_alone(
    app: ASGIApp, wazuh: FakeWazuh
) -> None:
    async with httpx2.AsyncClient(
        # The cookie is Secure, so the client keeps it only with https, as a browser does.
        transport=httpx2.ASGITransport(app),
        base_url="https://testserver",
        headers={"Origin": "https://testserver"},
    ) as browser:

        async def sign_in() -> int:
            login = {"name": "analyst", "password": wazuh.passwords["analyst"]}
            return (await browser.post("/sign-in", json=login)).status_code

        assert await sign_in() == 204
        answer_to_the_old_one = wazuh.may_answer
        answer_to_the_old_one.clear()
        old_request = asyncio.create_task(browser.get("/search"))
        await wazuh.wait_for_logins(2)
        wazuh.may_answer = asyncio.Event()
        wazuh.may_answer.set()
        wazuh.passwords["analyst"] = "changed"
        assert await sign_in() == 204
        cookie = browser.cookies[COOKIE]

        answer_to_the_old_one.set()
        old_answer = await old_request

        assert old_answer.status_code == 401
        assert "Set-Cookie" not in old_answer.headers
        assert browser.cookies[COOKIE] == cookie
        # Signed in, or this would be a 401.
        assert (await browser.get("/no-such-address")).status_code == 404


def test_the_session_ends_also_when_the_route_handles_the_error_itself(
    client: TestClient, wazuh: FakeWazuh
) -> None:
    cookie = sign_in(client, wazuh)
    wazuh.passwords["analyst"] = "changed"

    assert client.get("/checklist", headers=cookie).json() == "Wazuh refused the login"

    assert is_over(client.get("/no-such-address", headers=cookie))


@pytest.mark.parametrize("fault", [None, 403, 500])
def test_a_login_that_is_right_keeps_its_session(
    client: TestClient, wazuh: FakeWazuh, fault: int | None
) -> None:
    """403 means that the person may not read the alerts, and the others that Wazuh has a fault."""
    cookie = sign_in(client, wazuh)
    wazuh.status, wazuh.is_down = fault, fault is None

    assert client.get("/search", headers=cookie).status_code == 500
    assert client.get("/checklist", headers=cookie).status_code == 200

    assert client.get("/no-such-address", headers=cookie).status_code == 404
