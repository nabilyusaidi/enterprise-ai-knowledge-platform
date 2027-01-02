"""The address that a request comes from, as the limits on signing in count it."""

import logging
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address

from starlette.datastructures import Headers
from starlette.requests import HTTPConnection
from starlette.status import HTTP_400_BAD_REQUEST
from starlette.types import ASGIApp, Receive, Scope, Send
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from knowledge_platform.api.request_checks import refuse

# Everybody whose address is not known shares it, and so shares one limit.
UNKNOWN_ADDRESS = "unknown"

# A provider gives one customer at least this many addresses, so a single one would limit nobody.
_IPV6_BITS_OF_ONE_PERSON = 64

_logger = logging.getLogger(__name__)


class TrustNamedProxies:
    """Uses the forwarded address and scheme only when a proxy named in the settings sent them.

    Refuses a request when the server may have replaced its address already. uvicorn does that by
    itself for 127.0.0.1, and then the sender could choose the address that counts.
    """

    def __init__(self, app: ASGIApp, proxies: Iterable[IPv4Address | IPv6Address]) -> None:
        self.app = app
        self._proxies = frozenset(_plain(proxy) for proxy in proxies)
        self._with_proxies = ProxyHeadersMiddleware(
            app, [form for proxy in self._proxies for form in _forms(proxy)]
        )
        self._has_warned = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan" and self._may_be_replaced(scope):
            if not self._has_warned:
                self._has_warned = True
                _logger.warning(
                    "refused a request with its own address in X-Forwarded-For. When this happens"
                    " to everybody, start uvicorn with --no-proxy-headers"
                )
            detail = "The platform cannot tell where this request comes from."
            await refuse(scope, receive, send, HTTP_400_BAD_REQUEST, detail)
            return
        await self._with_proxies(scope, receive, send)

    def _may_be_replaced(self, scope: Scope) -> bool:
        if not scope.get("client"):
            return False
        client = _read_or_keep(scope["client"][0])
        header = ",".join(Headers(scope=scope).getlist("x-forwarded-for"))
        forwarded = [part.strip() for part in header.split(",")]
        # Somebody behind a named proxy can write its address too. The proxy adds the sender last,
        # and that is never the proxy itself.
        compared = forwarded[-1:] if client in self._proxies else forwarded
        # uvicorn leaves out a port, but takes over a damaged address as it is.
        return any(client in (_read_or_keep(_without_port(part)), part) for part in compared)


def client_address(connection: HTTPConnection) -> str:
    """The address of one person, or `UNKNOWN_ADDRESS`. For IPv6 the network they use."""
    address = _read(connection.client.host) if connection.client else None
    if address is None:
        return UNKNOWN_ADDRESS
    if isinstance(address, IPv4Address):
        return str(address)
    return str(IPv6Network((int(address), _IPV6_BITS_OF_ONE_PERSON), strict=False))


def _without_port(value: str) -> str:
    if value.startswith("["):
        return value[1:].partition("]")[0]
    return value.partition(":")[0] if value.count(":") == 1 else value


def _read_or_keep(host: str) -> IPv4Address | IPv6Address | str:
    return _read(host) or host


def _read(host: str) -> IPv4Address | IPv6Address | None:
    try:
        address = ip_address(host)
    except ValueError:
        return None
    return _plain(address)


def _plain(address: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    """An IPv4 address that is written in the form of IPv6 is the same address."""
    return getattr(address, "ipv4_mapped", None) or address


def _forms(address: IPv4Address | IPv6Address) -> tuple[str, ...]:
    """Each form of the address, because uvicorn takes them for different ones."""
    return (str(address), f"::ffff:{address}") if address.version == 4 else (str(address),)
