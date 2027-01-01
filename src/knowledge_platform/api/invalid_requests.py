"""Errors about wrong data, without the data in the answer or in the log."""

import logging
from collections.abc import Iterable
from typing import Any

from fastapi import FastAPI, Request, WebSocket
from fastapi.exceptions import (
    RequestValidationError,
    ResponseValidationError,
    WebSocketRequestValidationError,
)
from fastapi.responses import JSONResponse
from starlette.status import (
    HTTP_422_UNPROCESSABLE_CONTENT,
    HTTP_500_INTERNAL_SERVER_ERROR,
    WS_1008_POLICY_VIOLATION,
)

_logger = logging.getLogger(__name__)


def hide_invalid_input(app: FastAPI) -> None:
    """Replace FastAPI's standard errors, which repeat the data. A mounted app needs it too."""
    app.add_exception_handler(RequestValidationError, _answer_request)
    app.add_exception_handler(ResponseValidationError, _report_wrong_answer)
    app.add_exception_handler(WebSocketRequestValidationError, _close_websocket)


async def _answer_request(_: Request, error: RequestValidationError) -> JSONResponse:
    detail = _problems(error.errors())
    return JSONResponse({"detail": detail}, status_code=HTTP_422_UNPROCESSABLE_CONTENT)


async def _report_wrong_answer(request: Request, error: ResponseValidationError) -> JSONResponse:
    # A fault in our own route. The standard error would write the whole answer into the log.
    route = request.scope["endpoint"].__qualname__
    _logger.error("the answer of %s does not fit its model: %s", route, _problems(error.errors()))
    detail = "The platform could not build the answer. Its log says more."
    return JSONResponse({"detail": detail}, status_code=HTTP_500_INTERNAL_SERVER_ERROR)


async def _close_websocket(socket: WebSocket, _: WebSocketRequestValidationError) -> None:
    await socket.close(code=WS_1008_POLICY_VIOLATION)


def _problems(errors: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    # The name of a field and the message are left out as well: both can hold what was sent.
    # A set, because one request can have thousands of wrong fields.
    found = {(str(item["loc"][0]), item["type"]) for item in errors}
    return [{"place": place, "problem": problem} for place, problem in sorted(found)]
