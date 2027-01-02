"""The routes to sign in with a Wazuh login and to sign out."""

import logging

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from starlette.status import (
    HTTP_204_NO_CONTENT,
    HTTP_401_UNAUTHORIZED,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_502_BAD_GATEWAY,
    HTTP_503_SERVICE_UNAVAILABLE,
)

from knowledge_platform.api.client_address import client_address
from knowledge_platform.api.session_cookie import (
    read_session_id,
    remove_session_cookie,
    set_session_cookie,
)
from knowledge_platform.api.sessions import TooManySessionsError
from knowledge_platform.api.sign_in_limits import TooManyAttemptsError
from knowledge_platform.core import RetrievalError, TemporaryRetrievalError
from knowledge_platform.packs.wazuh import LoginRefusedError, WazuhLogin

# Anybody can send this request, so it must not fill the memory. A name and a password fit easily.
_MAX_SIGN_IN_BYTES = 4096

_logger = logging.getLogger(__name__)

router = APIRouter()


@router.post("/sign-in", status_code=HTTP_204_NO_CONTENT, max_body_size=_MAX_SIGN_IN_BYTES)
async def sign_in(login: WazuhLogin, request: Request) -> Response:
    """Start a session when Wazuh accepts the name and the password."""
    state = request.app.state
    try:
        attempt = state.sign_in_limits.begin(client_address(request), login.name)
    except TooManyAttemptsError as error:
        answer = _refusal(
            HTTP_429_TOO_MANY_REQUESTS, "Too many sign-in attempts. Try again later."
        )
        answer.headers["Retry-After"] = str(error.seconds)
        return answer
    is_wrong = False
    try:
        await state.wazuh.check(login)
    except LoginRefusedError:
        is_wrong = True
        return _refusal(HTTP_401_UNAUTHORIZED, "Wazuh did not accept this name and password.")
    except TemporaryRetrievalError as error:
        _logger.warning("a sign-in could not be checked: %s", error)
        return _refusal(
            HTTP_503_SERVICE_UNAVAILABLE, "Wazuh does not answer. Try again in a few minutes."
        )
    except RetrievalError as error:
        _logger.error("no sign-in can be checked: %s", error)
        return _refusal(
            HTTP_502_BAD_GATEWAY,
            "The platform could not check the login with Wazuh. Its log says more.",
        )
    finally:
        state.sign_in_limits.finish(attempt, wrong_password=is_wrong)
    return _start_session(login, request)


@router.post("/sign-out", status_code=HTTP_204_NO_CONTENT)
async def sign_out(request: Request) -> Response:
    """End the session and remove the cookie, also when the session has already ended."""
    _end_session(request)
    answer = Response(status_code=HTTP_204_NO_CONTENT)
    remove_session_cookie(answer)
    return answer


def _start_session(login: WazuhLogin, request: Request) -> Response:
    # The browser is about to lose the id of its session before this one.
    _end_session(request)
    try:
        session_id = request.app.state.sessions.start(login)
    except TooManySessionsError:
        return _refusal(
            HTTP_503_SERVICE_UNAVAILABLE, "Too many people are signed in. Try again later."
        )
    answer = Response(status_code=HTTP_204_NO_CONTENT)
    set_session_cookie(answer, session_id)
    return answer


def _end_session(request: Request) -> None:
    session_id = read_session_id(request)
    if session_id is not None:
        request.app.state.sessions.end(session_id)


def _refusal(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)
