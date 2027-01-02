"""The cookie that holds the session id: its name and its settings, in one place.

docs/interfaces.md says how the cookie works without HTTPS.
"""

from fastapi import Response
from pydantic import SecretStr
from starlette.requests import HTTPConnection

# With "__Host-" a browser accepts the cookie only with Secure, with the path "/" and without a
# domain, so another name under the same domain cannot set it.
COOKIE_NAME = "__Host-session"
_SETTINGS = {"path": "/", "secure": True, "httponly": True, "samesite": "strict"}


def set_session_cookie(response: Response, session_id: SecretStr) -> None:
    """Without an end date: the session store decides when a session ends."""
    response.set_cookie(COOKIE_NAME, session_id.get_secret_value(), **_SETTINGS)


def remove_session_cookie(response: Response) -> None:
    """With the same settings, or the browser ignores it for a name with "__Host-"."""
    response.delete_cookie(COOKIE_NAME, **_SETTINGS)


def read_session_id(connection: HTTPConnection) -> SecretStr | None:
    """The only way to a session id. An id in the address or the body never counts."""
    # Not connection.cookies: it also takes a name with odd spaces around it, which a browser does
    # not protect as a "__Host-" name.
    pairs = [
        pair.strip(" \t").partition("=")
        for header in connection.headers.getlist("cookie")
        for pair in header.split(";")
    ]
    values = [value for name, _, value in pairs if name == COOKIE_NAME]
    # A browser keeps one cookie with this name. Two would mean that somebody added one.
    return SecretStr(values[0]) if len(values) == 1 and values[0] else None
