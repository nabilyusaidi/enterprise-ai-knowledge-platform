"""The connector contract: read changes from a source, and optionally act on it."""

import math
from collections.abc import Mapping
from hashlib import sha256
from types import MappingProxyType
from typing import Annotated, Protocol, Self, runtime_checkable

from pydantic import Field, model_validator

from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.items import RequiredText, SourceRef
from knowledge_platform.core.json_data import (
    MAX_PLACE_LENGTH,
    MAX_PLACES,
    JsonObject,
    is_storable_text,
    without_unstorable,
)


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


def storable_text(text: str, max_length: int) -> str:
    """Return the text of a result as a text column can hold it, with a note of what is missing.

    The end of a text that is too long is cut off. Character 0 and half of a surrogate pair are
    removed, because PostgreSQL refuses them. The same text always gives the same result, and a
    second time changes nothing. The hash keeps two texts apart that are the same without these
    parts.
    """
    kept = text.replace("\x00", "")
    if not is_storable_text(kept):
        kept = kept.encode("utf-8", "ignore").decode()
    done = ["characters left out"] if kept != text else []
    if not done and len(text) <= max_length:
        return text
    digest = sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:_HASH_LENGTH]
    note = f"[{', '.join([*done, f'sha256 {digest}'])}]"
    if len(kept) + len(note) + 1 > max_length:
        note = f"[{', '.join([*done, 'shortened', f'sha256 {digest}'])}]"
    start = kept[: max_length - len(note) - 1]
    return f"{start} {note}" if start.strip() else note


# A change of these lengths in SourceRef has the same effect as one of _HASH_LENGTH.
_MAX_REF_LENGTHS = MappingProxyType(
    {
        name: max_length
        for name, field in SourceRef.model_fields.items()
        for constraint in field.metadata
        if (max_length := getattr(constraint, "max_length", None)) is not None
    }
)


# The most JSON a receipt can take beside `previous`. One character takes up to 12 bytes.
MAX_RECEIPT_BYTES_BESIDE_PREVIOUS = (
    12 * (sum(_MAX_REF_LENGTHS.values()) + MAX_PLACES * MAX_PLACE_LENGTH) + 1_000
)
# Stands for a value of a result that is not text and cannot be stored either, such as bytes.
NOT_STORABLE = "[left out]"


def _storable_ref(ref: Mapping[object, object]) -> tuple[Mapping[object, object], tuple[str, ...]]:
    """Return the ref as it can be stored, and the parts in which something was left out.

    A part that is blank, missing or a plain number stays as it is, and is then refused. A note in
    its place would make it look like a real one.
    """
    cleaned = {name: _storable_part(name, part) for name, part in ref.items()}
    return cleaned, tuple(
        f"ref.{name}"
        for name, part in ref.items()
        if name in _MAX_REF_LENGTHS and not _is_kept(part)
    )


def _storable_part(name: object, part: object) -> object:
    if name not in _MAX_REF_LENGTHS:
        return part
    if isinstance(part, str):
        return storable_text(part, _MAX_REF_LENGTHS[name]) if part.strip() else part
    return part if _is_kept(part) else NOT_STORABLE


def _is_kept(part: object) -> bool:
    if isinstance(part, str) and "\x00" in part:
        return False
    return without_unstorable(part, "").left_out == 0


class LeftOut(ReadOnlyModel):
    """Values that were too large to keep: their size as JSON, and the SHA-256 of that JSON."""

    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ValuesLeftOut(ReadOnlyModel):
    """Values that cannot be stored: how many, and the places of the first ones in the receipt."""

    count: int = Field(ge=1)
    places: tuple[Annotated[str, Field(max_length=MAX_PLACE_LENGTH)], ...] = Field(
        min_length=1, max_length=MAX_PLACES
    )


class ActionReceipt(ReadOnlyModel):
    """The item that was created or changed. `already_done` is true for a repeated key.

    `previous` holds the old values when the action edited an item, so a person can restore them.
    When they were too large to save, it is None and `previous_left_out` is set. A person then
    cannot undo the action with this receipt.

    A value that cannot be stored is left out, such as bytes, NaN or a broken character, and
    `values_left_out` is set. Everything else stays.

    An id that is too long or has such a character is made to fit, but only when `ref` is a dict:
    see `ActionConnector.perform`.
    """

    ref: SourceRef
    already_done: bool
    previous: JsonObject | None = Field(default=None, repr=False)
    # Neither is written when empty, so a version without these fields can still read the receipt.
    previous_left_out: LeftOut | None = Field(default=None, exclude_if=lambda value: value is None)
    values_left_out: ValuesLeftOut | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @model_validator(mode="before")
    @classmethod
    def _keep_what_can_be_stored(cls, data: object) -> object:
        # Never an error, because the action already ran.
        if not isinstance(data, Mapping):
            return data
        previous, count, places = without_unstorable(data.get("previous"), "previous")
        if previous is not None and not isinstance(previous, Mapping):
            previous, count, places = None, 1, ("previous",)
        cleaned = {**data, "previous": previous}
        if isinstance(ref := data.get("ref"), Mapping):
            cleaned["ref"], places_in_ref = _storable_ref(ref)
            count, places = count + len(places_in_ref), places_in_ref + places
        if count:
            cleaned["values_left_out"] = _added_up(data.get("values_left_out"), count, places)
        if previous is not None:
            # When both are given, the old values are kept.
            cleaned.pop("previous_left_out", None)
        return cleaned


def _added_up(earlier: object, count: int, places: tuple[str, ...]) -> ValuesLeftOut:
    if earlier is not None:
        before = ValuesLeftOut.model_validate(earlier)
        count, places = before.count + count, before.places + places
    return ValuesLeftOut(count=count, places=places[:MAX_PLACES])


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
        "source_id": ...}, ...)`. An id that is too long or has a character that cannot be stored
        is then made to fit. `SourceRef(...)` raises an error for it, and the result of an action
        that already ran would be lost.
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
