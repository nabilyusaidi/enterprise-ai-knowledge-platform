import pytest
from fastapi import Request
from starlette.types import Message, Receive, Scope, Send
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from knowledge_platform.api.client_address import (
    UNKNOWN_ADDRESS,
    TrustNamedProxies,
    client_address,
)
from knowledge_platform.api.settings import load_api_settings

PROXY = "172.18.0.5"
PERSON = "192.0.2.1"


class Seen:
    """An app that remembers what it was given."""

    address = scheme = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        self.address = client_address(Request(scope))
        self.scheme = scope["scheme"]


async def seen_by_the_app(
    client: str | None, *forwarded: str, trusted: str = "", scheme: str = "", uvicorn: str = ""
) -> Seen:
    seen = Seen()
    proxies = load_api_settings({"API_TRUSTED_PROXIES": trusted}).trusted_proxies
    app = TrustNamedProxies(seen, proxies)
    if uvicorn:
        app = ProxyHeadersMiddleware(app, trusted_hosts=uvicorn)
    headers = [(b"x-forwarded-for", value.encode()) for value in forwarded]
    if scheme:
        headers.append((b"x-forwarded-proto", scheme.encode()))
    scope = {
        "type": "http",
        "scheme": "http",
        "client": (client, 50_000) if client else None,
        "headers": headers,
    }
    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    await app(scope, None, send)
    seen.status = sent[0]["status"] if sent else None
    return seen


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("client", "forwarded", "trusted", "expected"),
    [
        (PERSON, [], "", PERSON),
        (PERSON, ["10.0.0.1"], "", PERSON),
        ("127.0.0.1", ["10.0.0.1"], "", "127.0.0.1"),
        (PERSON, ["10.0.0.1"], PROXY, PERSON),
        (PROXY, [], PROXY, PROXY),
        (PROXY, [PERSON], PROXY, PERSON),
        (PROXY, [f"{PERSON}:4711"], PROXY, PERSON),
        (PROXY, [f"10.0.0.1, {PERSON}"], PROXY, PERSON),
        (PROXY, ["10.0.0.1", PERSON], PROXY, PERSON),
        (PROXY, [f"10.0.0.1, {PERSON}, 172.18.0.6"], f"{PROXY},172.18.0.6", PERSON),
        (PROXY, [f"{PROXY}, {PERSON}"], PROXY, PERSON),
        # Another proxy in the chain can write an IPv4 address in the form of IPv6.
        (PROXY, [f"{PERSON}, ::ffff:172.18.0.6"], f"{PROXY},172.18.0.6", PERSON),
        (PROXY, [f"{PERSON}, ::FFFF:ac12:6"], f"{PROXY},172.18.0.6", PERSON),
        (PROXY, [f"{PERSON}, 172.18.0.6"], f"{PROXY},::ffff:172.18.0.6", PERSON),
        (f"::ffff:{PROXY}", [PERSON], PROXY, PERSON),
        (PROXY, [f"{PERSON}, ::ffff:172.18.0.7"], f"{PROXY},172.18.0.6", "172.18.0.7"),
        (PROXY, ["not-an-address"], PROXY, UNKNOWN_ADDRESS),
        (None, [], "", UNKNOWN_ADDRESS),
        ("::ffff:192.0.2.1", [], "", PERSON),
        # One household or machine usually has all the addresses that start the same.
        ("2001:db8:1:2:3:4:5:6", [], "", "2001:db8:1:2::/64"),
        ("2001:db8:1:2::9", [], "", "2001:db8:1:2::/64"),
    ],
)
async def test_the_address_that_counts(
    client: str | None, forwarded: list[str], trusted: str, expected: str
) -> None:
    assert (await seen_by_the_app(client, *forwarded, trusted=trusted)).address == expected


@pytest.mark.anyio
@pytest.mark.parametrize("trusted_by_uvicorn", ["127.0.0.1", "*"])
@pytest.mark.parametrize(
    "false",
    [
        "10.0.0.1",
        "10.0.0.1:4711",
        "[2001:db8::1]:4711",
        "10.0.0.1, x",
        # uvicorn takes over a damaged address as it is.
        "10.0.0.1:x",
        "10.0.0.1:",
        "[::1",
        "[::1]x",
        "x:1",
    ],
)
async def test_an_address_that_uvicorn_took_from_a_header_is_refused(
    trusted_by_uvicorn: str, false: str
) -> None:
    """Without `--no-proxy-headers` uvicorn trusts every program on this machine by itself."""
    seen = await seen_by_the_app("127.0.0.1", false, uvicorn=trusted_by_uvicorn)

    assert (seen.address, seen.status) == (None, 400)


@pytest.mark.anyio
async def test_the_own_address_is_found_in_every_line_of_the_header() -> None:
    assert (await seen_by_the_app(PERSON, "10.0.0.1", PERSON)).status == 400


@pytest.mark.anyio
async def test_only_a_named_proxy_decides_whether_the_address_is_https() -> None:
    assert (await seen_by_the_app(PROXY, scheme="https", trusted=PROXY)).scheme == "https"
    assert (await seen_by_the_app(PERSON, scheme="https", trusted=PROXY)).scheme == "http"
