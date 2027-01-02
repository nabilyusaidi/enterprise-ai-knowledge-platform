import secrets

import pytest
from app_routes import COOKIE
from fastapi import Request, Response
from pydantic import SecretStr

from knowledge_platform.api.session_cookie import (
    read_session_id,
    remove_session_cookie,
    set_session_cookie,
)


def test_the_cookie_has_every_protection_and_no_end_date() -> None:
    session_id = secrets.token_urlsafe(32)
    response = Response()

    set_session_cookie(response, SecretStr(session_id))

    name_and_value, *settings = response.headers["Set-Cookie"].split("; ")
    assert name_and_value == f"{COOKIE}={session_id}"
    assert sorted(settings) == ["HttpOnly", "Path=/", "SameSite=strict", "Secure"]


def test_the_cookie_is_removed_with_the_settings_it_was_set_with() -> None:
    written, removed = Response(), Response()
    set_session_cookie(written, SecretStr("id"))
    remove_session_cookie(removed)

    settings = written.headers["Set-Cookie"].split("; ")[1:]
    name_and_value, *others = removed.headers["Set-Cookie"].split("; ")

    assert name_and_value == f'{COOKIE}=""'
    assert set(settings) < set(others)
    # What is left only says that the cookie is over.
    assert {other.partition("=")[0] for other in set(others) - set(settings)} == {
        "Max-Age",
        "expires",
    }


def test_the_id_that_was_written_is_read_back_and_hidden_in_text() -> None:
    session_id = secrets.token_urlsafe(32)
    request = Request(
        {"type": "http", "headers": [(b"cookie", f"other=1; {COOKIE}={session_id}".encode())]}
    )

    found = read_session_id(request)

    assert found == SecretStr(session_id)
    assert session_id not in repr(found)


@pytest.mark.parametrize(
    "cookies",
    [
        [f"{COOKIE}=first; {COOKIE}=second"],
        [f"{COOKIE}=first", f"{COOKIE}=second"],
        [f"\xa0{COOKIE}=second"],
        [f"\x1f{COOKIE}=second"],
        [f"{COOKIE.lower()}=second"],
        [COOKIE],
    ],
)
def test_two_cookies_and_a_name_that_only_looks_the_same_are_no_id(cookies: list[str]) -> None:
    headers = [(b"cookie", cookie.encode("latin-1")) for cookie in cookies]

    assert read_session_id(Request({"type": "http", "headers": headers})) is None


def test_a_missing_and_an_empty_cookie_are_no_id() -> None:
    for headers in ([], [(b"cookie", f"{COOKIE}=".encode())]):
        assert read_session_id(Request({"type": "http", "headers": headers})) is None
