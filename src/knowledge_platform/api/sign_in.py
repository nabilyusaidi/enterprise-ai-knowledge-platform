"""The routes to sign in with a Wazuh login and to sign out."""

from fastapi import APIRouter, Request, Response
from starlette.status import HTTP_204_NO_CONTENT

from knowledge_platform.api.client_address import client_address
from knowledge_platform.api.session_cookie import (
    read_session_id,
    remove_session_cookie,
    set_session_cookie,
)
from knowledge_platform.packs.wazuh import LoginRefusedError, WazuhLogin

# Anybody can send this request, so it must not fill the memory. A name and a password fit easily.
_MAX_SIGN_IN_BYTES = 4096

router = APIRouter()


@router.post("/sign-in", status_code=HTTP_204_NO_CONTENT, max_body_size=_MAX_SIGN_IN_BYTES)
async def sign_in(login: WazuhLogin, request: Request) -> Response:
    """Start a session when Wazuh accepts the name and the password.

    The errors become answers in `error_answers.py`.
    """
    state = request.app.state
    attempt = state.sign_in_limits.begin(client_address(request), login.name)
    is_wrong = False
    try:
        await state.wazuh.check(login)
    except LoginRefusedError:
        is_wrong = True
        raise
    finally:
        state.sign_in_limits.finish(attempt, wrong_password=is_wrong)
    # The browser is about to lose the id of its session before this one.
    _end_session(request)
    answer = Response(status_code=HTTP_204_NO_CONTENT)
    set_session_cookie(answer, state.sessions.start(login))
    return answer


@router.post("/sign-out", status_code=HTTP_204_NO_CONTENT)
async def sign_out(request: Request) -> Response:
    """End the session and remove the cookie, also when the session has already ended."""
    _end_session(request)
    answer = Response(status_code=HTTP_204_NO_CONTENT)
    remove_session_cookie(answer)
    return answer


def _end_session(request: Request) -> None:
    session_id = read_session_id(request)
    if session_id is not None:
        request.app.state.sessions.end(session_id)
