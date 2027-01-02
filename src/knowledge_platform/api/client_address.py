"""The address that a request comes from, as the limits on signing in count it."""

import logging
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address

from starlette.datastructures import Headers
from starlette.requests import HTTPConnection
from starlette.types import ASGIApp, Receive, Scope, Send
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

# Everybody whose address is not known shares it, and so shares one limit.
UNKNOWN_ADDRESS = "unknown"

# A provider gives one customer at least this many addresses, so a single one would limit nobody.
_IPV6_BITS_OF_ONE_PERSON = 64

_logger = logging.getLogger(__name__)


class TrustNamedProxies:
    """Uses the forwarded address and scheme only when a proxy named in the settings sent them."""

    def __init__(self, app: ASGIApp, proxies: Iterable[IPv4Address | IPv6Address]) -> None:
        self.app = app
        self._with_proxies = ProxyHeadersMiddleware(app, [str(address) for address in proxies])
        self._has_warned = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan" and _was_taken_from_a_header(scope):
            if not self._has_warned:
                self._has_warned = True
                _logger.warning(
                    "the server replaces the address of a request with a forwarded one, so these"
                    " requests share one limit: start uvicorn with --no-proxy-headers"
                )
            scope = {**scope, "client": None}
        await self._with_proxies({**scope}, receive, send)


def client_address(connection: HTTPConnection) -> str:
    """The address of one person, or `UNKNOWN_ADDRESS`. For IPv6 the network they use."""
    address = _read(connection.client.host) if connection.client else None
    if address is None:
        return UNKNOWN_ADDRESS
    if isinstance(address, IPv4Address):
        return str(address)
    return str(IPv6Network((int(address), _IPV6_BITS_OF_ONE_PERSON), strict=False))


def _was_taken_from_a_header(scope: Scope) -> bool:
    """uvicorn does this by itself for 127.0.0.1, before the app sees the request."""
    client = _read(scope["client"][0]) if scope.get("client") else None
    forwarded = ",".join(Headers(scope=scope).getlist("x-forwarded-for")).split(",")
    return bool(client) and client in {_read(_without_port(part.strip())) for part in forwarded}


def _without_port(value: str) -> str:
    if value.startswith("["):
        return value[1:].partition("]")[0]
    return value.partition(":")[0] if value.count(":") == 1 else value


def _read(host: str) -> IPv4Address | IPv6Address | None:
    try:
        address = ip_address(host)
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address
