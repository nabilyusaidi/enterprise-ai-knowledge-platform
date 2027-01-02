"""Limits on wrong passwords, for each name and for each address.

The project owner decided the numbers on 2027-01-02. The counts are only in memory, so a restart
clears them, as it does with the sessions.
"""

import math
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, replace
from hashlib import sha256
from threading import Lock

from knowledge_platform.api.clock import seconds_since_start_of_machine

_MINUTE = 60
# For names and for addresses each. One entry takes less than 1 KB.
_MOST_KEYS = 10_000
# When other attempts for the same name or address still wait for Wazuh.
_WAIT_FOR_OTHERS_SECONDS = 1
# A pass over a full list for every request would let many requests keep the API busy.
_SECONDS_BETWEEN_PASSES = 1


class TooManyAttemptsError(Exception):
    """The name or the address is refused. It does not say which one, or for which name."""

    def __init__(self, seconds: int) -> None:
        super().__init__("too many sign-in attempts, try again later")
        self.seconds = seconds


@dataclass(frozen=True)
class Attempt:
    """One sign-in that waits for the answer of Wazuh."""

    address: str
    name: str


@dataclass(frozen=True)
class _Count:
    # When each wrong password was refused, oldest first.
    wrong: tuple[float, ...] = ()
    running: int = 0


class _Counter:
    """Counts the wrong passwords of each key, and refuses a key that reached the limit."""

    def __init__(self, limit: int, seconds: float) -> None:
        self._limit = limit
        self._seconds = seconds
        self._counts: dict[str, _Count] = {}
        self._last_pass = -math.inf

    def seconds_to_wait(self, key: str, now: float) -> float:
        """0 when one more attempt may start."""
        count = self._current(key, now)
        if len(count.wrong) >= self._limit:
            return count.wrong[-1] + self._seconds - now
        # A running attempt may turn out wrong, so it takes a place until it ends.
        if len(count.wrong) + count.running >= self._limit:
            return _WAIT_FOR_OTHERS_SECONDS
        if key not in self._counts and self._is_full(now):
            # Dropping a count instead would let somebody end a block with many other names.
            return self._seconds
        return 0

    def start(self, key: str, now: float) -> None:
        count = self._current(key, now)
        self._counts[key] = replace(count, running=count.running + 1)

    def finish(self, key: str, now: float, *, wrong_password: bool) -> None:
        count = self._current(key, now)
        self._keep(
            key,
            _Count(
                wrong=(*count.wrong, now) if wrong_password else count.wrong,
                running=count.running - 1,
            ),
        )

    def _current(self, key: str, now: float) -> _Count:
        """Without the wrong passwords that no longer count."""
        count = self._counts.get(key, _Count())
        if len(count.wrong) >= self._limit and now - count.wrong[-1] < self._seconds:
            # The block lasts the whole time after the last one, also when the first is older.
            return count
        recent = tuple(then for then in count.wrong if now - then < self._seconds)
        return replace(count, wrong=recent)

    def _is_full(self, now: float) -> bool:
        if len(self._counts) < _MOST_KEYS:
            return False
        if now - self._last_pass < _SECONDS_BETWEEN_PASSES:
            return True
        self._last_pass = now
        for key in tuple(self._counts):
            self._keep(key, self._current(key, now))
        return len(self._counts) >= _MOST_KEYS

    def _keep(self, key: str, count: _Count) -> None:
        if count == _Count():
            self._counts.pop(key, None)
        else:
            self._counts[key] = count


class SignInLimits:
    """Call `begin` before Wazuh is asked and `finish` after it, whatever the answer was.

    Safe to use from several threads.
    """

    def __init__(self, *, clock: Callable[[], float] = seconds_since_start_of_machine) -> None:
        self._clock = clock
        self._lock = Lock()
        self._addresses = _Counter(limit=5, seconds=5 * _MINUTE)
        self._names = _Counter(limit=3, seconds=15 * _MINUTE)

    def begin(self, address: str, name: str) -> Attempt:
        """Raises TooManyAttemptsError when the name or the address reached its limit."""
        attempt = Attempt(address=address, name=_hash_of_name(name))
        with self._lock:
            now = self._clock()
            seconds = max(
                self._addresses.seconds_to_wait(attempt.address, now),
                self._names.seconds_to_wait(attempt.name, now),
            )
            if seconds > 0:
                raise TooManyAttemptsError(math.ceil(seconds))
            self._addresses.start(attempt.address, now)
            self._names.start(attempt.name, now)
        return attempt

    def finish(self, attempt: Attempt, *, wrong_password: bool) -> None:
        """Only a password that Wazuh refused counts."""
        with self._lock:
            now = self._clock()
            self._addresses.finish(attempt.address, now, wrong_password=wrong_password)
            self._names.finish(attempt.name, now, wrong_password=wrong_password)


def _hash_of_name(name: str) -> str:
    """One key for every spelling. Hashed, because people sometimes type their password here."""
    spelling = unicodedata.normalize("NFKC", name).strip().casefold()
    return sha256(spelling.encode("utf-8", "surrogatepass")).hexdigest()
