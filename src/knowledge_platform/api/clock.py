"""The clock for everything in the API that ends after a while."""

import time


def seconds_since_start_of_machine() -> float:
    # Changing the date does not move this clock. Unlike time.monotonic() it also counts the time
    # that the machine sleeps, so a session cannot outlive its limits that way. Linux only.
    return time.clock_gettime(time.CLOCK_BOOTTIME)
