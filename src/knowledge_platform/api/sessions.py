"""Keeps the login of each person who signed in, in the memory of this process only.

A restart signs everyone out. The reasons are in docs/decisions/0010-sessions-in-memory.md.
"""

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from threading import Lock

from pydantic import SecretStr

from knowledge_platform.api.settings import ApiSettings

_SESSION_ID_BYTES = 32
_SECONDS_PER_MINUTE = 60
_SECONDS_PER_HOUR = 3600


class NoSessionError(Exception):
    """The session has ended or never existed. The two are not told apart."""

    def __init__(self) -> None:
        super().__init__("there is no such session, sign in again")


class TooManySessionsError(Exception):
    """No place is free for one more session."""

    def __init__(self) -> None:
        super().__init__("too many people are signed in, try again later")


def _seconds_since_start_of_machine() -> float:
    # Changing the date does not move this clock. Unlike time.monotonic() it also counts the time
    # that the machine sleeps, so a session cannot outlive its limits that way. Linux only.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass(frozen=True)
class _Session[Login]:
    login: Login = field(repr=False)
    started: float
    last_used: float


class SessionStore[Login]:
    """The sessions of one process. Safe to use from several threads.

    Ids are `SecretStr`, so that a log line or an error shows only asterisks.
    """

    def __init__(
        self,
        settings: ApiSettings,
        *,
        clock: Callable[[], float] = _seconds_since_start_of_machine,
    ) -> None:
        self._idle_seconds = settings.session_idle_minutes * _SECONDS_PER_MINUTE
        self._total_seconds = settings.session_total_hours * _SECONDS_PER_HOUR
        self._limit = settings.session_limit
        self._clock = clock
        self._lock = Lock()
        self._sessions: dict[SecretStr, _Session[Login]] = {}

    def start(self, login: Login) -> SecretStr:
        """Keep a login that Wazuh accepted. Raises TooManySessionsError when no place is free."""
        with self._lock:
            now = self._drop_ended()
            # Ending the oldest session instead would let one person sign out all the others.
            if len(self._sessions) >= self._limit:
                raise TooManySessionsError
            session_id = SecretStr(secrets.token_urlsafe(_SESSION_ID_BYTES))
            self._sessions[session_id] = _Session(login=login, started=now, last_used=now)
            return session_id

    def find(self, session_id: SecretStr) -> Login:
        """The login of a session, which counts as use. Raises NoSessionError."""
        with self._lock:
            now = self._drop_ended()
            session = self._sessions.get(session_id)
            if session is None:
                raise NoSessionError
            self._sessions[session_id] = replace(session, last_used=now)
            return session.login

    def end(self, session_id: SecretStr) -> None:
        """Sign out. A session that has already ended is no error."""
        with self._lock:
            self._drop_ended()
            self._sessions.pop(session_id, None)

    def remove_ended(self) -> None:
        """Drop the logins of ended sessions. Call it on a timer, for when nobody uses the API."""
        with self._lock:
            self._drop_ended()

    def _drop_ended(self) -> float:
        """Needs the lock. Gives the time it used. The limit on sessions keeps the pass short."""
        now = self._clock()
        ended = [
            session_id
            for session_id, session in self._sessions.items()
            if now - session.last_used >= self._idle_seconds
            or now - session.started >= self._total_seconds
        ]
        for session_id in ended:
            del self._sessions[session_id]
        return now
