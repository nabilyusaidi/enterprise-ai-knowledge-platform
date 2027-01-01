"""The cookie that holds the session id: its name and its settings, in one place.

docs/interfaces.md says how the cookie works without HTTPS.
"""

from fastapi import Response
from pydantic import SecretStr
from starlette.requests import HTTPConnection

# With "__Host-" a browser accepts the cookie only with Secure, with the path "/" and without a
# domain, so another name under the same domain cannot set it.
COOKIE_NAME = "__Host-session"


def set_session_cookie(response: Response, session_id: SecretStr) -> None:
    """Without an end date: the session store decides when a session ends."""
    response.set_cookie(
        COOKIE_NAME,
        session_id.get_secret_value(),
        path="/",
        secure=True,
        httponly=True,
        samesite="strict",
    )


def read_session_id(connection: HTTPConnection) -> SecretStr | None:
    """The only way to a session id. An id in the address or the body never counts."""
    value = connection.cookies.get(COOKIE_NAME)
    return SecretStr(value) if value else None
