import secrets

from app_routes import COOKIE
from fastapi import Request, Response
from knowledge_platform.api.session_cookie import read_session_id, set_session_cookie
from pydantic import SecretStr


def test_the_cookie_has_every_protection_and_no_end_date() -> None:
    session_id = secrets.token_urlsafe(32)
    response = Response()

    set_session_cookie(response, SecretStr(session_id))

    name_and_value, *settings = response.headers["Set-Cookie"].split("; ")
    assert name_and_value == f"{COOKIE}={session_id}"
    assert sorted(settings) == ["HttpOnly", "Path=/", "SameSite=strict", "Secure"]


def test_the_id_that_was_written_is_read_back_and_hidden_in_text() -> None:
    session_id = secrets.token_urlsafe(32)
    request = Request(
        {"type": "http", "headers": [(b"cookie", f"other=1; {COOKIE}={session_id}".encode())]}
    )

    found = read_session_id(request)

    assert found == SecretStr(session_id)
    assert session_id not in repr(found)


def test_a_missing_and_an_empty_cookie_are_no_id() -> None:
    for headers in ([], [(b"cookie", f"{COOKIE}=".encode())]):
        assert read_session_id(Request({"type": "http", "headers": headers})) is None
