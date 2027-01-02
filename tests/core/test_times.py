"""The one form in which a sentence says a time."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from knowledge_platform.core import say_range, say_time

MOMENT = datetime(2026, 10, 5, 4, 4, 59, 999_000, tzinfo=UTC)


def test_a_time_is_in_utc_to_the_minute() -> None:
    elsewhere = MOMENT.astimezone(timezone(timedelta(hours=8)))

    assert say_time(MOMENT) == say_time(elsewhere) == "04:04 UTC on 5 October 2026"


@pytest.mark.parametrize(
    ("start", "end", "text"),
    [
        (MOMENT, MOMENT + timedelta(hours=2), "about 04:04 to 06:04 UTC on 5 October 2026"),
        # Rounded, so it must never read as an exact time.
        (MOMENT, MOMENT + timedelta(seconds=1), "about 04:04 to 04:05 UTC on 5 October 2026"),
        (
            MOMENT - timedelta(days=30),
            MOMENT,
            "about 04:04 on 5 September to 04:04 UTC on 5 October 2026",
        ),
        (
            MOMENT - timedelta(days=300),
            MOMENT,
            "about 04:04 on 9 December 2025 to 04:04 UTC on 5 October 2026",
        ),
        (None, MOMENT, "until about 04:04 UTC on 5 October 2026"),
    ],
)
def test_a_range(start: datetime | None, end: datetime, text: str) -> None:
    assert say_range(start, end) == text
