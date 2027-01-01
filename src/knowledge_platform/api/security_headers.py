"""Security headers for every answer of the API."""

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


class SecurityHeaders:
    """Wraps the whole app and sets the headers, also over those a route set itself.

    Not for `add_middleware`: FastAPI answers a crash outside that, without the headers.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                # MutableHeaders finds only names in lower case, and a route can send others.
                sent = [(name.lower(), value) for name, value in message.get("headers", [])]
                headers = MutableHeaders(raw=sent)
                headers.update(_HEADERS)
                message = {**message, "headers": headers.raw}
            await send(message)

        await self.app(scope, receive, send_with_headers)
