"""Wazuh, asked with the login of the person who sent the request."""

from collections.abc import AsyncIterator, Callable

import httpx2
from fastapi import Request

from knowledge_platform.api.session_cookie import read_session_id
from knowledge_platform.core import RetrievalError, TemporaryRetrievalError
from knowledge_platform.packs.wazuh import (
    Indexer,
    IndexerSettings,
    LoginRefusedError,
    WazuhLogin,
)


class LoginNotCheckedError(Exception):
    """Nobody knows whether the login is right. Trying again helps only when it is temporary."""

    def __init__(self, reason: str, *, is_temporary: bool) -> None:
        super().__init__(reason)
        self.is_temporary = is_temporary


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

    def open(self, login: WazuhLogin, *, on_login_refused: Callable[[], None]) -> Indexer:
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
        """Raises LoginRefusedError, or LoginNotCheckedError when the answer is not known."""
        try:
            # There is no session yet that could end.
            async with self.open(login, on_login_refused=lambda: None) as indexer:
                await indexer.check_login()
        except LoginRefusedError:
            raise
        except RetrievalError as error:
            is_temporary = isinstance(error, TemporaryRetrievalError)
            raise LoginNotCheckedError(str(error), is_temporary=is_temporary) from error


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
