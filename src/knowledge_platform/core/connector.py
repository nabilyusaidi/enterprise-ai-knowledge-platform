"""The connector contract: read changes from a source, and optionally act on it."""

import math
import re
from collections.abc import Mapping
from hashlib import sha256
from reprlib import Repr
from types import MappingProxyType
from typing import Annotated, Protocol, Self, runtime_checkable
from uuid import UUID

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
    kept = _without_broken_characters(text)
    done = ["characters left out"] if kept != text else []
    if not done and len(text) <= max_length:
        return text
    digest = sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:_HASH_LENGTH]
    note = f"[{', '.join([*done, f'sha256 {digest}'])}]"
    if len(kept) + len(note) + 1 > max_length:
        note = f"[{', '.join([*done, 'shortened', f'sha256 {digest}'])}]"
    start = kept[: max_length - len(note) - 1]
    return f"{start} {note}" if start.strip() else note


def _without_broken_characters(text: str) -> str:
    kept = text.replace("\x00", "")
    return kept if is_storable_text(kept) else kept.encode("utf-8", "ignore").decode()


# A change of these lengths in SourceRef has the same effect as one of _HASH_LENGTH.
_MAX_REF_LENGTHS = MappingProxyType(
    {
        name: max_length
        for name, field in SourceRef.model_fields.items()
        for constraint in field.metadata
        if (max_length := getattr(constraint, "max_length", None)) is not None
    }
)


MAX_UNUSABLE_ID_LENGTH = 100
# Cuts long values, and never fails on one that cannot show itself.
_SHORT_REPR = Repr(
    maxstring=MAX_UNUSABLE_ID_LENGTH,
    maxlong=MAX_UNUSABLE_ID_LENGTH,
    maxother=MAX_UNUSABLE_ID_LENGTH,
)
_MEMORY_ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")
# The most JSON a receipt can take beside `previous`. One character takes up to 12 bytes.
MAX_RECEIPT_BYTES_BESIDE_PREVIOUS = (
    12 * (sum(_MAX_REF_LENGTHS.values()) + MAX_PLACES * MAX_PLACE_LENGTH + MAX_UNUSABLE_ID_LENGTH)
    + 1_000
)
# Stands for a value of a result that is not text and cannot be stored either, such as bytes.
NOT_STORABLE = "[left out]"


def _storable_ref(
    ref: Mapping[object, object],
) -> tuple[Mapping[object, object] | None, tuple[str, ...]]:
    """Return the ref as it can be stored, and the parts in which something was left out.

    Without a readable id there is no ref: a note in its place would look like a real id. An
    unreadable source or instance becomes a note, so that the id is still kept.
    """
    cleaned: dict[object, object] = {}
    places: list[str] = []
    for name, max_length in _MAX_REF_LENGTHS.items():
        part = ref.get(name)
        text = _id_as_text(part) if name == "source_id" else part
        readable = _without_broken_characters(text) if isinstance(text, str) else ""
        cleaned[name] = storable_text(text, max_length) if readable.strip() else NOT_STORABLE
        if readable != text or not readable.strip():
            places.append(f"ref.{name}")
        if name == "source_id" and not readable.strip():
            return None, (*places,)
    if ref.keys() - _MAX_REF_LENGTHS.keys():
        places.append("ref")
    return cleaned, tuple(places)


def _id_as_text(part: object) -> object:
    """Many sources number their items, so a plain number or a UUID is an id too."""
    if isinstance(part, UUID):
        return str(part)
    is_number = isinstance(part, int) and not isinstance(part, bool)
    return str(part) if is_number and without_unstorable(part, "").left_out == 0 else part


def _text_of_unusable_id(ref: Mapping[object, object]) -> str | None:
    """Show what came in place of an id, such as bytes. None when it was text or missing."""
    part = ref.get("source_id")
    if part is None or isinstance(part, str):
        return None
    # An address in the memory is another one each time the same result is sent.
    text = _MEMORY_ADDRESS.sub("", _SHORT_REPR.repr(part))
    shown = "".join(character if character.isprintable() else " " for character in text)
    return storable_text(shown, MAX_UNUSABLE_ID_LENGTH)


class LeftOut(ReadOnlyModel):
    """Values that were too large to keep: their size as JSON, and the SHA-256 of that JSON."""

    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class ValuesLeftOut(ReadOnlyModel):
    """Values that cannot be stored: how many, and the places of the first ones in the receipt."""

    count: int = Field(ge=1)
    # Left out of repr, because a place holds names from the old values.
    places: tuple[Annotated[str, Field(max_length=MAX_PLACE_LENGTH)], ...] = Field(
        min_length=1, max_length=MAX_PLACES, repr=False
    )


class ActionReceipt(ReadOnlyModel):
    """The item that was created or changed. `already_done` is true for a repeated key.

    `previous` holds the old values when the action edited an item, so a person can restore them.
    When they were too large to save, or the case had no room for them, it is None and
    `previous_left_out` is set. A person then cannot undo the action with this receipt.

    A value that cannot be stored is left out, such as bytes, NaN or a broken character, and
    `values_left_out` is set. Everything else stays.

    An id that is too long or has such a character is made to fit, but only when `ref` is a dict:
    see `ActionConnector.perform`. Without a readable id `ref` is None, and a person has to find
    the item. `unusable_id` then shows what came in its place, when that was no text.
    """

    ref: SourceRef | None
    unusable_id: str | None = Field(
        default=None,
        max_length=MAX_UNUSABLE_ID_LENGTH,
        repr=False,
        exclude_if=lambda value: value is None,
    )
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
        ref, places_in_ref, unusable_id = data.get("ref"), (), data.get("unusable_id")
        if isinstance(ref, Mapping):
            given = ref
            ref, places_in_ref = _storable_ref(given)
            unusable_id = None if ref is not None else _text_of_unusable_id(given)
        elif not isinstance(ref, SourceRef):
            # A stored receipt without a ref says so already.
            is_noted = ref is None and data.get("values_left_out") is not None
            ref, places_in_ref = None, () if is_noted else ("ref",)
        count, places = count + len(places_in_ref), places_in_ref + places
        cleaned = {**data, "ref": ref, "unusable_id": unusable_id, "previous": previous}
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
        may have worked although its answer was lost. After a timeout the same command comes again,
        and its receipt then names the item that is there.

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
