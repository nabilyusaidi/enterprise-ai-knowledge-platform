"""Base for every shared type: read-only, checked on every change, safe error messages."""

from collections.abc import Mapping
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
