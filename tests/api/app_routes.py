"""Helpers for the tests of the whole app: its routes, mounted apps and sessions."""

import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.types import ASGIApp
from starlette.websockets import WebSocketDisconnect

from knowledge_platform.packs.wazuh import WazuhLogin

WEBSITE = "http://testserver"
COOKIE = "__Host-session"
REFUSAL = {"detail": "Sign in first."}


@dataclass(frozen=True)
class Address:
    method: str
    path: str


def fastapi_of(app: ASGIApp) -> FastAPI:
    """The FastAPI app inside the checks that wrap it."""
    while not isinstance(app, FastAPI):
        app = app.app
    return app


def start_session(app: ASGIApp, name: str = "analyst") -> dict[str, str]:
    """The cookie of a person who signed in."""
    login = WazuhLogin(name=name, password=SecretStr(secrets.token_urlsafe(24)))
    session_id = fastapi_of(app).state.sessions.start(login).get_secret_value()
    return {"Cookie": f"{COOKIE}={session_id}"}


def apps_of(app: ASGIApp, prefix: str = "") -> Iterator[tuple[str, ASGIApp]]:
    """The app and every app mounted in it, each with the start of its addresses."""
    while not hasattr(app, "routes") and hasattr(app, "app"):
        app = app.app
    yield prefix, app
    for context in iter_route_contexts(getattr(app, "routes", [])):
        if isinstance(context.original_route, Mount):
            yield from apps_of(context.app, prefix + context.path)


def routes_of(app: ASGIApp) -> Iterator[Address]:
    for prefix, found in apps_of(app):
        if prefix:
            # Also for a mounted app that does not list its routes, such as a folder of files.
            yield Address("GET", prefix)
            yield Address("GET", f"{prefix}/no-such-address")
        yield from _own_routes(found, prefix)


def _own_routes(app: ASGIApp, prefix: str) -> Iterator[Address]:
    router = getattr(app, "router", app)
    if hasattr(router, "_iter_low_priority_routes"):
        # FastAPI keeps the files of `app.frontend()` outside its list of routes.
        assert not list(router._iter_low_priority_routes()), "this check does not know frontend()"
    for context in iter_route_contexts(getattr(app, "routes", [])):
        path = prefix + re.sub(r"\{[^}]*\}", "1", context.path or "")
        route = context.original_route
        if isinstance(route, WebSocketRoute):
            yield Address("WEBSOCKET", path)
        elif isinstance(route, Route):
            # A route without a list of methods answers all of them.
            for method in sorted(context.methods or {"GET", "POST"}):
                yield Address(method, path)
        else:
            assert isinstance(route, Mount), f"this check does not know {route!r}"


def open_without_session(app: ASGIApp) -> set[Address]:
    """Every address that gives another answer than the refusal."""
    client = TestClient(app, raise_server_exceptions=False, follow_redirects=False)
    return {address for address in routes_of(app) if not _is_refused(client, address)}


def _is_refused(client: TestClient, address: Address) -> bool:
    headers = {"Origin": WEBSITE}
    if address.method == "WEBSOCKET":
        try:
            with client.websocket_connect(address.path, headers=headers):
                return False
        except WebSocketDisconnect as closed:
            # A wrong parameter closes with the same code, so the reason counts too.
            return (closed.code, closed.reason) == (1008, REFUSAL["detail"])
    answer = client.request(address.method, address.path, headers=headers)
    # An answer to HEAD never has a body.
    return answer.status_code == 401 and (address.method == "HEAD" or answer.json() == REFUSAL)
