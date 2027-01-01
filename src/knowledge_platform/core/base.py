"""Base for every shared type: read-only, checked on every change, safe error messages."""

from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from traceback import extract_tb
from typing import Any, Self

from pydantic import BaseModel, ConfigDict


class ReadOnlyModel(BaseModel):
    # Input is hidden in errors because source text can hold passwords and ends up in logs.
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    def model_copy(
        self,
        *,
        update: Mapping[str, Any] | None = None,  # noqa: ANN401
        deep: bool = False,
    ) -> Self:
        """Return a changed copy. Unlike the Pydantic default, the changes are checked."""
        current = {name: getattr(self, name) for name in type(self).model_fields}
        return type(self).model_validate(current | dict(update or {}))


def describe_crash(error: Exception) -> str:
    """Name the error and where it happened. Its message is left out: it can hold content."""
    frame = extract_tb(error.__traceback__)[-1]
    return f"{type(error).__name__} at {Path(frame.filename).name}:{frame.lineno}"


def reject_repeated(what: str, names: Iterable[object]) -> None:
    repeated = [name for name, count in Counter(names).items() if count > 1]
    if repeated:
        raise ValueError(f"{what} used more than once: {repeated}")
