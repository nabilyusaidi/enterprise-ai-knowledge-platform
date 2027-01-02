"""Wazuh, asked with the login of the person who sent the request."""

from collections.abc import AsyncIterator, Callable

import httpx2
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.status import HTTP_401_UNAUTHORIZED

from knowledge_platform.api.session_cookie import read_session_id, remove_session_cookie
from knowledge_platform.core import RetrievalError
from knowledge_platform.packs.wazuh import (
    Indexer,
    IndexerSettings,
    LoginRefusedError,
    WazuhLogin,
)


class WazuhConnection:
    """Opens a connection to the one Wazuh of the settings, for one person at a time."""

    def __init__(
        self,
        settings: IndexerSettings | None,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    def open(
        self, login: WazuhLogin, *, on_login_refused: Callable[[], None] | None = None
    ) -> Indexer:
        """Raises RetrievalError when the settings do not name a Wazuh."""
        if self._settings is None:
            raise RetrievalError("no Wazuh is set up, see PACK_WAZUH__INDEXER_URL")
        return Indexer(
            self._settings,
            login,
            transport=self._transport,
            on_login_refused=on_login_refused,
        )

    async def check(self, login: WazuhLogin) -> None:
        """Raises LoginRefusedError, or another RetrievalError when the answer is not known."""
        async with self.open(login) as indexer:
            await indexer.check_login()


async def person_indexer(request: Request) -> AsyncIterator[Indexer]:
    """What a route depends on to ask Wazuh. The session ends when Wazuh refuses its login.

    It ends at that moment, so also when the route catches the error and answers all the same.
    """
    state = request.app.state
    session_id = read_session_id(request)
    async with state.wazuh.open(
        request.state.login, on_login_refused=lambda: state.sessions.end(session_id)
    ) as indexer:
        yield indexer


async def ask_to_sign_in_again(_: Request, __: LoginRefusedError) -> JSONResponse:
    """The answer when a route does not catch the error."""
    detail = "Wazuh no longer accepts this login. Sign in again."
    answer = JSONResponse({"detail": detail}, status_code=HTTP_401_UNAUTHORIZED)
    remove_session_cookie(answer)
    return answer
