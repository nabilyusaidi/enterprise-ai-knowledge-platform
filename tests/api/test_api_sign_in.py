"""Signing in and out through the whole app, with a made-up Wazuh."""

import asyncio
import json
import logging
import secrets
from collections.abc import Iterator

import httpx2
import psycopg
import pytest
from api_clock import Clock
from app_routes import COOKIE, REFUSAL, WEBSITE, fastapi_of
from attached_errors import text_of_error_and_attached
from fake_wazuh import FakeWazuh, connect
from fastapi.testclient import TestClient
from psycopg import sql
from pydantic import SecretStr
from starlette.types import ASGIApp

from knowledge_platform.api.app import create_app
from knowledge_platform.api.sessions import NoSessionError
from knowledge_platform.packs.wazuh import LoginRefusedError, WazuhLogin
from knowledge_platform.storage import DatabaseSettings

MINUTE = 60
OWN_PAGE = {"Origin": WEBSITE, "Sec-Fetch-Site": "same-origin"}
WRONG_PASSWORD = {"detail": "Wazuh did not accept this name and password."}
NO_ANSWER = {"detail": "Wazuh does not answer. Try again in a few minutes."}
CANNOT_CHECK = {"detail": "The platform could not check the login with Wazuh. Its log says more."}
TOO_MANY_ATTEMPTS = {"detail": "Too many sign-in attempts. Try again later."}
NAMES = ("analyst", "second", "third")


@pytest.fixture
def wazuh() -> FakeWazuh:
    return FakeWazuh({name: secrets.token_urlsafe(24) for name in NAMES})


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def app(wazuh: FakeWazuh, clock: Clock) -> ASGIApp:
    app = create_app(clock=clock)
    connect(app, wazuh)
    return app


@pytest.fixture
def client(app: ASGIApp) -> Iterator[TestClient]:
    with TestClient(app, headers=OWN_PAGE, raise_server_exceptions=False) as client:
        yield client


def sign_in(client: TestClient, name: str, password: str, **headers: str) -> httpx2.Response:
    return client.post("/sign-in", json={"name": name, "password": password}, headers=headers)


def cookie_of(answer: httpx2.Response) -> dict[str, str]:
    """Written by hand, because the test client does not keep a Secure cookie over http."""
    return {"Cookie": answer.headers["Set-Cookie"].partition(";")[0]}


def session_id_of(answer: httpx2.Response) -> SecretStr:
    return SecretStr(cookie_of(answer)["Cookie"].removeprefix(f"{COOKIE}="))


def is_signed_in(client: TestClient, cookie: dict[str, str]) -> bool:
    """An address that does not exist says so only to a person with a session."""
    return client.get("/no-such-address", headers=cookie).status_code == 404


def test_the_right_password_starts_a_session(client: TestClient, wazuh: FakeWazuh) -> None:
    password = wazuh.passwords["analyst"]

    answer = sign_in(client, "analyst", password)

    assert (answer.status_code, answer.content) == (204, b"")
    assert wazuh.logins == [("analyst", password)]
    _, *settings = answer.headers["Set-Cookie"].split("; ")
    assert sorted(settings) == ["HttpOnly", "Path=/", "SameSite=strict", "Secure"]
    assert is_signed_in(client, cookie_of(answer))


def test_a_wrong_password_a_silent_wazuh_and_a_reached_limit_give_three_answers(
    client: TestClient, wazuh: FakeWazuh
) -> None:
    wrong = sign_in(client, "analyst", "wrong")
    wazuh.is_down = True
    silent = sign_in(client, "analyst", wazuh.passwords["analyst"])
    wazuh.is_down = False
    for _ in range(2):
        sign_in(client, "analyst", "wrong")
    limited = sign_in(client, "analyst", wazuh.passwords["analyst"])

    assert (wrong.status_code, wrong.json()) == (401, WRONG_PASSWORD)
    assert (silent.status_code, silent.json()) == (503, NO_ANSWER)
    assert (limited.status_code, limited.json()) == (429, TOO_MANY_ATTEMPTS)
    assert limited.headers["Retry-After"] == str(15 * MINUTE)
    for answer in (wrong, silent, limited):
        assert "Set-Cookie" not in answer.headers


@pytest.mark.parametrize("status", [302, 400, 403, 404])
def test_a_wazuh_that_cannot_check_the_login_is_not_a_wrong_password(
    client: TestClient, wazuh: FakeWazuh, caplog: pytest.LogCaptureFixture, status: int
) -> None:
    wazuh.status = status

    answers = [sign_in(client, "analyst", "any") for _ in range(6)]

    assert {answer.status_code for answer in answers} == {502}
    assert answers[0].json() == CANNOT_CHECK
    assert f"status {status}" in caplog.text


def test_without_settings_for_wazuh_nobody_can_sign_in(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.delenv("PACK_WAZUH__INDEXER_URL", raising=False)
    client = TestClient(create_app(), headers=OWN_PAGE)

    answer = sign_in(client, "analyst", "any")

    assert client.get("/health").status_code == 200
    assert (answer.status_code, answer.json()) == (502, CANNOT_CHECK)
    assert "PACK_WAZUH__INDEXER_URL" in caplog.text


def test_a_sign_in_from_another_website_is_refused(client: TestClient, wazuh: FakeWazuh) -> None:
    login = {"name": "analyst", "password": wazuh.passwords["analyst"]}
    for path in ("/sign-in", "/sign-out"):
        answer = client.post(path, json=login, headers={"Origin": "http://testserver:8443"})
        assert answer.status_code == 403
    assert wazuh.logins == []


def test_everybody_signed_in_is_an_answer_of_its_own(
    monkeypatch: pytest.MonkeyPatch, wazuh: FakeWazuh
) -> None:
    monkeypatch.setenv("API_SESSION_LIMIT", "1")
    app = create_app()
    connect(app, wazuh)
    client = TestClient(app, headers=OWN_PAGE)
    assert sign_in(client, "analyst", wazuh.passwords["analyst"]).status_code == 204

    answer = sign_in(client, "second", wazuh.passwords["second"])

    assert (answer.status_code, answer.json()) == (
        503,
        {"detail": "Too many people are signed in. Try again later."},
    )


def test_a_fourth_sign_in_ends_the_oldest_session_of_that_person_only(
    client: TestClient, wazuh: FakeWazuh
) -> None:
    other = cookie_of(sign_in(client, "second", wazuh.passwords["second"]))
    cookies = [cookie_of(sign_in(client, "analyst", wazuh.passwords["analyst"])) for _ in range(4)]

    assert [is_signed_in(client, cookie) for cookie in cookies] == [False, True, True, True]
    assert is_signed_in(client, other)


def test_signing_in_again_in_the_same_browser_ends_the_session_before(
    client: TestClient, wazuh: FakeWazuh
) -> None:
    first = cookie_of(sign_in(client, "analyst", wazuh.passwords["analyst"]))
    refused = sign_in(client, "second", "wrong", **first)
    assert refused.status_code == 401
    assert is_signed_in(client, first)

    second = cookie_of(sign_in(client, "second", wazuh.passwords["second"], **first))

    assert (is_signed_in(client, first), is_signed_in(client, second)) == (False, True)


def assert_removes_the_cookie(answer: httpx2.Response) -> None:
    name_and_value, *settings = answer.headers["Set-Cookie"].split("; ")
    assert name_and_value == f'{COOKIE}=""'
    # Without the same settings a browser ignores it for a "__Host-" cookie.
    assert {"HttpOnly", "Max-Age=0", "Path=/", "SameSite=strict", "Secure"} <= set(settings)
    assert not any(setting.startswith("Domain") for setting in settings)


def test_signing_out_ends_the_session_and_removes_the_cookie(
    client: TestClient, app: ASGIApp, wazuh: FakeWazuh
) -> None:
    signed_in = sign_in(client, "analyst", wazuh.passwords["analyst"])
    other_device = cookie_of(sign_in(client, "analyst", wazuh.passwords["analyst"]))

    answer = client.post("/sign-out", headers=cookie_of(signed_in))

    assert answer.status_code == 204
    assert_removes_the_cookie(answer)
    with pytest.raises(NoSessionError):
        fastapi_of(app).state.sessions.find(session_id_of(signed_in))
    assert is_signed_in(client, other_device)


@pytest.mark.parametrize("kind", ["none", "unknown", "signed out", "too old"])
def test_signing_out_removes_the_cookie_of_a_session_that_has_ended(
    client: TestClient, wazuh: FakeWazuh, clock: Clock, kind: str
) -> None:
    cookie = {"none": {}, "unknown": {"Cookie": f"{COOKIE}=unknown"}}.get(kind)
    if cookie is None:
        cookie = cookie_of(sign_in(client, "analyst", wazuh.passwords["analyst"]))
        if kind == "signed out":
            client.post("/sign-out", headers=cookie)
        else:
            clock.advance(30 * MINUTE)
        assert client.get("/no-such-address", headers=cookie).json() == REFUSAL

    answer = client.post("/sign-out", headers=cookie)

    assert answer.status_code == 204
    assert_removes_the_cookie(answer)


@pytest.mark.parametrize("says_its_size", [True, False])
def test_a_sign_in_request_has_a_largest_size(
    client: TestClient, wazuh: FakeWazuh, says_its_size: bool
) -> None:
    def body(size: int) -> bytes:
        start, end = b'{"name": "analyst", "password": "', b'"}'
        return start + b"x" * (size - len(start) - len(end)) + end

    def send(content: bytes) -> httpx2.Response:
        # Sent in parts, the request has no Content-Length.
        parts = content if says_its_size else iter([content[:100], content[100:]])
        return client.post("/sign-in", content=parts, headers={"Content-Type": "application/json"})

    largest, too_large = send(body(4096)), send(body(4097))

    assert (largest.status_code, too_large.status_code) == (401, 413)
    assert "xxx" not in too_large.text
    assert len(wazuh.logins) == 1


WRONG_REQUESTS = {
    "no name": lambda secret: json.dumps({"password": secret}),
    "password in a list": lambda secret: json.dumps({"name": "a", "password": [secret]}),
    "an unknown field": lambda secret: json.dumps({"name": "a", "password": "b", secret: "c"}),
    "a name with a colon": lambda secret: json.dumps({"name": f"a:{secret}", "password": secret}),
    "a password that is no text": lambda secret: (
        '{"name": "a", "password": "' + secret + '\\ud800"}'
    ),
    "cut off": lambda secret: '{"name": "a", "password": "' + secret,
    "too large": lambda secret: json.dumps({"name": "a", "password": secret * 200}),
    "a list": lambda secret: json.dumps([secret]),
}


@pytest.mark.parametrize("case", WRONG_REQUESTS)
def test_a_wrong_request_gives_an_error_without_the_password(
    client: TestClient, wazuh: FakeWazuh, caplog: pytest.LogCaptureFixture, case: str
) -> None:
    caplog.set_level(logging.DEBUG)
    secret = secrets.token_urlsafe(24)

    answer = client.post(
        "/sign-in",
        content=WRONG_REQUESTS[case](secret),
        headers={"Content-Type": "application/json"},
    )

    assert answer.status_code in {400, 413, 422}
    assert secret[:6] not in f"{answer.headers}{answer.text}{caplog.text}"
    assert wazuh.logins == []


OUTCOMES = {"right": 204, "wrong": 401, "down": 503, "fault": 502, "limited": 429}


@pytest.mark.parametrize("outcome", OUTCOMES)
def test_no_answer_and_no_log_line_has_the_password(
    client: TestClient, wazuh: FakeWazuh, caplog: pytest.LogCaptureFixture, outcome: str
) -> None:
    caplog.set_level(logging.DEBUG)
    password = wazuh.passwords["analyst"]
    if outcome == "wrong":
        wazuh.passwords["analyst"] = "changed"
    if outcome == "limited":
        for _ in range(3):
            sign_in(client, "analyst", "wrong")
    wazuh.is_down = outcome == "down"
    wazuh.status = 400 if outcome == "fault" else None

    answer = sign_in(client, "analyst", password)

    assert answer.status_code == OUTCOMES[outcome]
    assert password not in f"{answer.headers}{answer.text}{caplog.text}"


@pytest.mark.parametrize("fault", ["wrong", "down", "status"])
def test_the_detailed_form_of_an_error_has_no_password(
    app: ASGIApp, wazuh: FakeWazuh, fault: str
) -> None:
    password = secrets.token_urlsafe(24)
    wazuh.is_down = fault == "down"
    wazuh.status = 400 if fault == "status" else None
    login = WazuhLogin(name="analyst", password=SecretStr(password))

    with pytest.raises(Exception, match="Wazuh") as caught:
        asyncio.run(fastapi_of(app).state.wazuh.check(login))

    assert isinstance(caught.value, LoginRefusedError) is (fault == "wrong")
    assert password not in text_of_error_and_attached(caught.value)


def _tables_with(settings: DatabaseSettings, text: str) -> list[str]:
    """Every table in which any value of any row holds the text."""
    with psycopg.connect(
        host=settings.host,
        port=settings.port,
        dbname=settings.name,
        user=settings.account,
        password=settings.password.get_secret_value(),
    ) as connection:
        names = connection.execute(
            "SELECT schemaname, tablename FROM pg_tables"
            " WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
        ).fetchall()
        assert names
        return [
            table
            for schema, table in names
            if connection.execute(
                sql.SQL("SELECT 1 FROM {} AS line WHERE line::text LIKE %s LIMIT 1").format(
                    sql.Identifier(schema, table)
                ),
                [f"%{text}%"],
            ).fetchone()
        ]


def test_the_password_is_not_in_the_database(
    own_database: DatabaseSettings,
    monkeypatch: pytest.MonkeyPatch,
    wazuh: FakeWazuh,
) -> None:
    # The app could use this database, if it had any code for it.
    for name in ("host", "port", "name"):
        monkeypatch.setenv(f"DATABASE_{name.upper()}", str(getattr(own_database, name)))
    app = create_app()
    connect(app, wazuh)
    password, wrong = wazuh.passwords["analyst"], secrets.token_urlsafe(24)
    with TestClient(app, headers=OWN_PAGE) as client:
        cookie = cookie_of(sign_in(client, "analyst", password))
        assert sign_in(client, "analyst", wrong).status_code == 401
        assert is_signed_in(client, cookie)

    assert _tables_with(own_database, password) == []
    assert _tables_with(own_database, wrong) == []


def test_the_check_above_finds_a_password_in_a_table(own_database: DatabaseSettings) -> None:
    password = secrets.token_urlsafe(24)
    with psycopg.connect(
        host=own_database.host,
        port=own_database.port,
        dbname=own_database.name,
        user=own_database.account,
        password=own_database.password.get_secret_value(),
    ) as connection:
        connection.execute("CREATE TABLE leak (content jsonb)")
        connection.execute(
            "INSERT INTO leak VALUES (%s)", [json.dumps({"login": {"password": password}})]
        )
        connection.commit()
        try:
            assert _tables_with(own_database, password) == ["leak"]
        finally:
            connection.execute("DROP TABLE leak")
