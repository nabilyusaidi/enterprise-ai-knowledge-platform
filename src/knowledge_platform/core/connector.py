"""The connector contract: read changes from a source, and optionally act on it."""

import math
from collections.abc import Mapping
from hashlib import sha256
from types import MappingProxyType
from typing import Annotated, Protocol, Self, runtime_checkable

from pydantic import BeforeValidator, Field, model_validator

from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.items import RequiredText, SourceRef
from knowledge_platform.core.json_data import JsonObject


class ConnectorError(Exception):
    """The source refused or failed, and trying again will not help."""


class TemporaryConnectorError(ConnectorError):
    """A timeout, a rate limit or a fault in the source. Worth trying again later.

    `retry_after` is the wait in seconds that the source asked for, if it gave one.
    """

    def __init__(self, message: str, *, retry_after: float | None = None) -> None:
        if retry_after is not None and not (math.isfinite(retry_after) and retry_after >= 0):
            raise ValueError("retry_after must be zero or more seconds")
        super().__init__(message)
        self.retry_after = retry_after


class PositionMovedError(Exception):
    """Another reader moved the saved position. The caller must roll back its page."""


class RawItem(ReadOnlyModel):
    """An item as the source sent it. The pack's mapping turns it into a record or document."""

    ref: SourceRef
    # Left out of repr, which often ends up in logs.
    payload: JsonObject = Field(repr=False)


class FetchPage(ReadOnlyModel):
    """One page of changes. `cursor` marks where the next fetch starts."""

    items: tuple[RawItem, ...]
    deleted: tuple[SourceRef, ...]
    cursor: RequiredText | None
    has_more: bool

    @model_validator(mode="after")
    def _is_consistent(self) -> Self:
        changed = {item.ref for item in self.items}
        deleted = set(self.deleted)
        if len({(ref.source, ref.instance) for ref in changed | deleted}) > 1:
            raise ValueError("a page must come from one source instance")
        if changed & deleted:
            raise ValueError("an item cannot be both changed and deleted in one page")
        if self.has_more and self.cursor is None:
            raise ValueError("a page with more to read needs a cursor")
        return self


class ActionCommand(ReadOnlyModel):
    """An approved action to carry out. The same `key` always means the same action."""

    key: RequiredText
    source: RequiredText
    instance: RequiredText
    action: RequiredText
    arguments: JsonObject = Field(repr=False)


# A result is recognised by its shortened text. With another length here, a result that was
# shortened before the change is not recognised when it is sent again, and could then close a case
# that was corrected since.
_HASH_LENGTH = 16


def shorten(text: str, max_length: int) -> str:
    """Return a text that is too long as its start and a note that says so.

    The same text always gives the same result. The hash keeps two long texts with the same start
    apart.
    """
    if len(text) <= max_length:
        return text
    digest = sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:_HASH_LENGTH]
    note = f" [shortened, sha256 {digest}]"
    return text[: max_length - len(note)] + note


# A change of these lengths in SourceRef has the same effect as one of _HASH_LENGTH.
_MAX_REF_LENGTHS = MappingProxyType(
    {
        name: max_length
        for name, field in SourceRef.model_fields.items()
        for constraint in field.metadata
        if (max_length := getattr(constraint, "max_length", None)) is not None
    }
)


def _shorten_ref(value: object) -> object:
    if not isinstance(value, Mapping):
        return value
    return {
        name: shorten(part, _MAX_REF_LENGTHS[name])
        # A blank id stays as it is, because the note would make it look like a real one.
        if isinstance(part, str) and part.strip() and name in _MAX_REF_LENGTHS
        else part
        for name, part in value.items()
    }


class LeftOut(ReadOnlyModel):
    """Values that were too large to keep: their size as JSON, and the SHA-256 of that JSON.

    A whole number with too many digits for JSON is counted in hexadecimal.
    """

    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ActionReceipt(ReadOnlyModel):
    """The item that was created or changed. `already_done` is true for a repeated key.

    `previous` holds the old values when the action edited an item, so a person can restore them.
    When they were too large to save, it is None and `previous_left_out` is set. A person then
    cannot undo the action with this receipt. When both are given, the old values are kept.

    An id that is too long is shortened, but only when `ref` is a dict: see
    `ActionConnector.perform`.
    """

    ref: Annotated[SourceRef, BeforeValidator(_shorten_ref)]
    already_done: bool
    previous: JsonObject | None = Field(default=None, repr=False)
    # Not written when empty, so a version without this field can still read the receipt.
    previous_left_out: LeftOut | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="before")
    @classmethod
    def _keep_old_values_over_the_note(cls, data: object) -> object:
        # Not an error, because the action already ran.
        if isinstance(data, Mapping) and data.get("previous") is not None:
            return {name: value for name, value in data.items() if name != "previous_left_out"}
        return data


class Connector(Protocol):
    """Reads one instance of one source. It is given its login details when it is created."""

    @property
    def source(self) -> str: ...

    @property
    def instance(self) -> str: ...

    async def fetch(self, cursor: str | None) -> FetchPage:
        """Return the changes after `cursor`, or from the start when it is None.

        Raises TemporaryConnectorError when a retry may help, ConnectorError when it will not.
        A failure is never returned as an empty page.
        """
        ...


@runtime_checkable
class ActionConnector(Connector, Protocol):
    """A connector that can also change its source."""

    async def perform(self, command: ActionCommand) -> ActionReceipt:
        """Carry out the action once. A repeated key returns the first result.

        The connector looks for the key in the source before acting, because an earlier attempt
        may have worked although its answer was lost.

        Give the receipt its `ref` as a dict: `ActionReceipt(ref={"source": ..., "instance": ...,
        "source_id": ...}, ...)`. An id that is too long is then shortened. `SourceRef(...)` raises
        an error for it, and the result of an action that already ran would be lost.
        """
        ...


class CheckpointStore(Protocol):
    """Remembers where each connector stopped."""

    async def load(self, source: str, instance: str) -> str | None: ...

    async def save(self, source: str, instance: str, cursor: str, *, expected: str | None) -> None:
        """Save the position when it still is `expected`, or raise PositionMovedError.

        `expected` is None when no position was saved yet.
        """
        ...
