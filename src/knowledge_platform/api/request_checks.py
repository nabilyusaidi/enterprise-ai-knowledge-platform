"""Checks around the whole app, so that a new route or a mounted app cannot be without them."""

from starlette.datastructures import Headers
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse
from starlette.status import (
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
    WS_1008_POLICY_VIOLATION,
)
from starlette.types import ASGIApp, Receive, Scope, Send
from starlette.websockets import WebSocketClose

from knowledge_platform.api.session_cookie import read_session_id
from knowledge_platform.api.sessions import NoSessionError, SessionStore

# The only routes that answer without a session, as method and exact path.
OPEN_ROUTES = frozenset({("GET", "/health"), ("POST", "/sign-in"), ("POST", "/sign-out")})

_METHODS_THAT_ONLY_READ = frozenset({"GET", "HEAD", "OPTIONS"})
_WEBSITE_SCHEMES = {"ws": "http", "wss": "https"}


class RefuseOtherWebsites:
    """Refuses a request that changes something, unless our own page sent it.

    A websocket counts as a change, because a browser lets any website open one.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] == "lifespan"
            or scope.get("method") in _METHODS_THAT_ONLY_READ
            or _is_from_own_page(scope)
        ):
            await self.app(scope, receive, send)
            return
        detail = "This request did not come from the platform's own page."
        await refuse(scope, receive, send, HTTP_403_FORBIDDEN, detail)


class RequireSession:
    """Refuses every request without a valid session, except those to `OPEN_ROUTES`.

    A route finds the login of the person in `request.state.login`.
    """

    def __init__(self, app: ASGIApp, sessions: SessionStore) -> None:
        self.app = app
        self._sessions = sessions

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan" or (scope.get("method"), scope["path"]) in OPEN_ROUTES:
            await self.app(scope, receive, send)
            return
        session_id = read_session_id(HTTPConnection(scope))
        try:
            if session_id is None:
                raise NoSessionError
            login = self._sessions.find(session_id, counts_as_use=_is_use(scope))
        except NoSessionError:
            # The same answer for every address, so it does not show which ones exist.
            await refuse(scope, receive, send, HTTP_401_UNAUTHORIZED, "Sign in first.")
            return
        state = {**scope.get("state", {}), "login": login}
        await self.app({**scope, "state": state}, receive, send)


def _is_use(scope: Scope) -> bool:
    """A browser sends the cookie also with what a page on another port of this machine asks for.

    Such a page must not keep a session open that the person has left.
    """
    headers = Headers(scope=scope)
    is_typed_by_the_person = headers.getlist("sec-fetch-site") == ["none"] and (
        "origin" not in headers
    )
    return is_typed_by_the_person or _is_from_own_page(scope)


def _is_from_own_page(scope: Scope) -> bool:
    headers = Headers(scope=scope)
    origins = headers.getlist("origin")
    fetch_sites = headers.getlist("sec-fetch-site")
    # Every current browser sends at least one of them with a change. Without both, nothing says
    # where the request comes from.
    if not origins and not fetch_sites:
        return False
    scheme = _WEBSITE_SCHEMES.get(scope["scheme"], scope["scheme"])
    own_origin = f"{scheme}://{headers.get('host', '')}"
    return all(origin == own_origin for origin in origins) and all(
        site == "same-origin" for site in fetch_sites
    )


async def refuse(scope: Scope, receive: Receive, send: Send, status: int, detail: str) -> None:
    """Answer a request, or close a websocket, before the app sees it."""
    if scope["type"] == "websocket":
        await WebSocketClose(code=WS_1008_POLICY_VIOLATION, reason=detail)(scope, receive, send)
        return
    await JSONResponse({"detail": detail}, status_code=status)(scope, receive, send)
