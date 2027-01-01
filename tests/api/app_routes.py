"""Finds every route of an app, also those of its routers and mounted apps."""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.types import ASGIApp
from starlette.websockets import WebSocketDisconnect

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


def routes_of(app: ASGIApp, prefix: str = "") -> Iterator[Address]:
    while not hasattr(app, "routes") and hasattr(app, "app"):
        app = app.app
    # An app that does not list its routes, such as a folder of files, has none here. Its mount
    # is tried below.
    for context in iter_route_contexts(getattr(app, "routes", [])):
        path = prefix + re.sub(r"\{[^}]*\}", "1", context.path or "")
        if isinstance(context.original_route, Mount):
            yield Address("GET", path or "/")
            yield Address("GET", f"{path}/no-such-address")
            yield from routes_of(context.app, path)
        elif isinstance(context.original_route, WebSocketRoute):
            yield Address("WEBSOCKET", path)
        elif isinstance(context.original_route, Route):
            # A route without a list of methods answers all of them.
            for method in sorted(context.methods or {"GET", "POST"}):
                yield Address(method, path)
        else:
            raise AssertionError(f"this check does not know {context.original_route!r}")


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
            return closed.code == 1008
    answer = client.request(address.method, address.path, headers=headers)
    # An answer to HEAD never has a body.
    return answer.status_code == 401 and (address.method == "HEAD" or answer.json() == REFUSAL)
