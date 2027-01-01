"""Shows what a tool that saves whole error objects could read from an error."""

from collections.abc import Iterator

from pydantic import ValidationError


def text_of_error_and_attached(error: BaseException) -> str:
    """The text and the values of an error and of every error attached to it."""
    return "\n".join(part for found in _with_attached(error) for part in _parts(found))


def _with_attached(error: BaseException) -> Iterator[BaseException]:
    waiting: list[BaseException | None] = [error]
    seen: set[int] = set()
    while waiting:
        found = waiting.pop()
        if found is None or id(found) in seen:
            continue
        seen.add(id(found))
        yield found
        waiting += [found.__cause__, found.__context__]


def _parts(error: BaseException) -> Iterator[str]:
    yield from (str(error), repr(error), repr(vars(error)))
    if isinstance(error, ValidationError):
        # Its text shortens a long value. This list holds the whole value.
        yield repr(error.errors())
