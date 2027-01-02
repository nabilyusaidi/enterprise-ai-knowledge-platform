"""Does a small piece of work again and again while the app runs."""

import asyncio
import logging
from collections.abc import Callable

_logger = logging.getLogger(__name__)


async def repeat(work: Callable[[], None], seconds: float, *, name: str) -> None:
    """Goes on after an error, until the task is cancelled. Logs each new kind of error once."""
    last_kind = None
    failures = 0
    while True:
        await asyncio.sleep(seconds)
        kind = None
        try:
            work()
        except Exception as error:  # noqa: BLE001 - one bad pass must never end the timer
            # Only the kind, because a message can hold what the work was about.
            kind = type(error).__name__
        if kind is None:
            if failures:
                _logger.warning("%s works again after %d failure(s)", name, failures)
            failures = 0
        else:
            failures += 1
            if kind != last_kind:
                _logger.error("%s failed and is tried again: %s", name, kind)
        last_kind = kind
