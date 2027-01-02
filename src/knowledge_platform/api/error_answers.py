"""The answers to the errors of signing in and of asking Wazuh. `create_app` registers them."""

import logging

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.status import (
    HTTP_401_UNAUTHORIZED,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_502_BAD_GATEWAY,
    HTTP_503_SERVICE_UNAVAILABLE,
)

from knowledge_platform.api.person_wazuh import LoginNotCheckedError
from knowledge_platform.api.sessions import TooManySessionsError
from knowledge_platform.api.sign_in_limits import SignInBusyError, TooManyAttemptsError
from knowledge_platform.packs.wazuh import LoginRefusedError

_BUSY_SECONDS = 1

_logger = logging.getLogger(__name__)


async def login_refused(request: Request, _: LoginRefusedError) -> JSONResponse:
    """Leaves the cookie alone: a slow answer could remove the one of a newer sign-in."""
    # Only a request with a session has a login there. Without one, it was the sign-in.
    if hasattr(request.state, "login"):
        detail = "Wazuh no longer accepts this login. Sign in again."
    else:
        detail = "Wazuh did not accept this name and password."
    return _answer(HTTP_401_UNAUTHORIZED, detail)


async def login_not_checked(_: Request, error: LoginNotCheckedError) -> JSONResponse:
    if error.is_temporary:
        _logger.warning("a sign-in could not be checked: %s", error)
        detail = "Wazuh does not answer. Try again in a few minutes."
        return _answer(HTTP_503_SERVICE_UNAVAILABLE, detail)
    _logger.error("no sign-in can be checked: %s", error)
    detail = "The platform could not check the login with Wazuh. Its log says more."
    return _answer(HTTP_502_BAD_GATEWAY, detail)


async def too_many_attempts(_: Request, error: TooManyAttemptsError) -> JSONResponse:
    detail = "Too many sign-in attempts. Try again later."
    return _answer(HTTP_429_TOO_MANY_REQUESTS, detail, retry_after=error.seconds)


async def sign_in_busy(_: Request, __: SignInBusyError) -> JSONResponse:
    detail = "The sign-in is busy. Try again in a moment."
    return _answer(HTTP_503_SERVICE_UNAVAILABLE, detail, retry_after=_BUSY_SECONDS)


async def too_many_sessions(_: Request, __: TooManySessionsError) -> JSONResponse:
    detail = "Too many people are signed in. Try again later."
    return _answer(HTTP_503_SERVICE_UNAVAILABLE, detail)


def _answer(status: int, detail: str, *, retry_after: int | None = None) -> JSONResponse:
    headers = None if retry_after is None else {"Retry-After": str(retry_after)}
    return JSONResponse({"detail": detail}, status_code=status, headers=headers)
