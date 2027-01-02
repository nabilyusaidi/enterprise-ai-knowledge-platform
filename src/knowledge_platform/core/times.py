"""The one form in which a sentence for a person says a time: in UTC, to the minute.

An exact time stays in the record or the search that it belongs to.
"""

from datetime import UTC, datetime

# Not from `calendar`, whose names follow the language settings of the computer.
_MONTHS = (
    *("January", "February", "March", "April", "May", "June", "July"),
    *("August", "September", "October", "November", "December"),
)


def say_time(moment: datetime) -> str:
    moment = moment.astimezone(UTC)
    return f"{moment:%H:%M} UTC on {_say_day(moment)} {moment.year}"


def say_range(start: datetime | None, end: datetime) -> str:
    """Says "about", because each end can be up to a minute earlier than the exact one."""
    if start is None:
        return f"until about {say_time(end)}"
    start, end = start.astimezone(UTC), end.astimezone(UTC)
    if start.date() == end.date():
        return f"about {start:%H:%M} to {say_time(end)}"
    year = "" if start.year == end.year else f" {start.year}"
    return f"about {start:%H:%M} on {_say_day(start)}{year} to {say_time(end)}"


def _say_day(moment: datetime) -> str:
    return f"{moment.day} {_MONTHS[moment.month - 1]}"
