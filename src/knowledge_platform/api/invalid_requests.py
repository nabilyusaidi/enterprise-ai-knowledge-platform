"""The answer to an invalid request, without anything that was sent."""

from fastapi import FastAPI, Request, WebSocket
from fastapi.exceptions import RequestValidationError, WebSocketRequestValidationError
from fastapi.responses import JSONResponse
from starlette.status import HTTP_422_UNPROCESSABLE_CONTENT, WS_1008_POLICY_VIOLATION


def hide_invalid_input(app: FastAPI) -> None:
    """Replace FastAPI's standard error, which repeats the input. A mounted app needs it too."""
    app.add_exception_handler(RequestValidationError, _answer_request)
    app.add_exception_handler(WebSocketRequestValidationError, _close_websocket)


async def _answer_request(_: Request, error: RequestValidationError) -> JSONResponse:
    # The name of a field and the message are left out as well: both can hold what was sent.
    # A set, because one request can have thousands of wrong fields.
    found = {(str(item["loc"][0]), item["type"]) for item in error.errors()}
    detail = [{"place": place, "problem": problem} for place, problem in sorted(found)]
    return JSONResponse({"detail": detail}, status_code=HTTP_422_UNPROCESSABLE_CONTENT)


async def _close_websocket(socket: WebSocket, _: WebSocketRequestValidationError) -> None:
    await socket.close(code=WS_1008_POLICY_VIOLATION)
