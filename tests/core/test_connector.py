import asyncio
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from knowledge_platform.core import (
    ActionCommand,
    ActionConnector,
    ActionReceipt,
    CheckpointStore,
    Connector,
    FetchPage,
    PositionMovedError,
    RawItem,
    SourceRef,
    TemporaryConnectorError,
)
from knowledge_platform.core.json_data import (
    MAX_DEPTH,
    MAX_PLACE_LENGTH,
    MAX_PLACES,
    _Cleaner,
    _Place,
    without_unstorable,
)


def ref(source_id: str, instance: str = "lab") -> SourceRef:
    return SourceRef(source="tickets", instance=instance, source_id=source_id)


def item(source_id: str) -> RawItem:
    return RawItem(ref=ref(source_id), payload={"subject": f"Ticket {source_id}"})


def command_with(arguments: dict[str, object], key: str = "case-1:1") -> ActionCommand:
    return ActionCommand.model_validate(
        {
            "key": key,
            "source": "tickets",
            "instance": "lab",
            "action": "create_ticket",
            "arguments": arguments,
        }
    )


class FakeConnector:
    """Holds a list of changes. The cursor is the number of changes already read."""

    source = "tickets"
    instance = "lab"

    def __init__(self, changes: list[RawItem | SourceRef], page_size: int = 2) -> None:
        self._changes = changes
        self._page_size = page_size
        self._created: dict[str, SourceRef] = {}

    async def fetch(self, cursor: str | None) -> FetchPage:
        start = int(cursor or 0)
        end = min(start + self._page_size, len(self._changes))
        page = self._changes[start:end]
        return FetchPage(
            items=tuple(change for change in page if isinstance(change, RawItem)),
            deleted=tuple(change for change in page if isinstance(change, SourceRef)),
            cursor=str(end),
            has_more=end < len(self._changes),
        )

    async def perform(self, command: ActionCommand) -> ActionReceipt:
        if command.key in self._created:
            return ActionReceipt(ref=self._created[command.key], already_done=True)
        created = ref(f"new-{len(self._created) + 1}")
        self._created = {**self._created, command.key: created}
        return ActionReceipt(ref=created, already_done=False)


class ReadOnlyConnector:
    source = "runbooks"
    instance = "repo"

    async def fetch(self, cursor: str | None) -> FetchPage:
        return FetchPage(items=(), deleted=(), cursor=cursor, has_more=False)


class FakeCheckpointStore:
    def __init__(self) -> None:
        self._cursors: Mapping[tuple[str, str], str] = {}

    async def load(self, source: str, instance: str) -> str | None:
        return self._cursors.get((source, instance))

    async def save(self, source: str, instance: str, cursor: str, *, expected: str | None) -> None:
        if self._cursors.get((source, instance)) != expected:
            raise PositionMovedError
        self._cursors = {**self._cursors, (source, instance): cursor}


async def read_all(connector: Connector, store: CheckpointStore) -> list[FetchPage]:
    pages: list[FetchPage] = []
    has_more = True
    while has_more:
        position = await store.load(connector.source, connector.instance)
        page = await connector.fetch(position)
        pages.append(page)
        if page.cursor is not None:
            await store.save(connector.source, connector.instance, page.cursor, expected=position)
        has_more = page.has_more
    return pages


def test_reads_every_page_and_reports_deletions() -> None:
    connector = FakeConnector([item("1"), item("2"), ref("1")])

    pages = asyncio.run(read_all(connector, FakeCheckpointStore()))

    assert [raw.ref.source_id for page in pages for raw in page.items] == ["1", "2"]
    assert [deleted.source_id for page in pages for deleted in page.deleted] == ["1"]


def test_next_run_continues_where_the_last_one_stopped() -> None:
    changes: list[RawItem | SourceRef] = [item("1"), item("2")]
    store = FakeCheckpointStore()

    async def run_twice() -> list[FetchPage]:
        await read_all(FakeConnector(changes), store)
        return await read_all(FakeConnector([*changes, item("3")]), store)

    pages = asyncio.run(run_twice())

    assert [raw.ref.source_id for page in pages for raw in page.items] == ["3"]


def test_checkpoints_are_kept_per_instance() -> None:
    store = FakeCheckpointStore()

    async def save_and_load() -> str | None:
        await store.save("tickets", "lab", "5", expected=None)
        return await store.load("tickets", "production")

    assert asyncio.run(save_and_load()) is None


def test_repeated_action_is_carried_out_once() -> None:
    connector = FakeConnector([])
    command = command_with({"subject": "SSH"})

    async def perform_twice() -> tuple[ActionReceipt, ActionReceipt]:
        return await connector.perform(command), await connector.perform(command)

    first, second = asyncio.run(perform_twice())

    assert first.ref == second.ref
    assert (first.already_done, second.already_done) == (False, True)


def test_only_connectors_with_perform_can_carry_out_actions() -> None:
    assert isinstance(FakeConnector([]), ActionConnector)
    assert not isinstance(ReadOnlyConnector(), ActionConnector)


def test_page_rejects_items_from_two_instances() -> None:
    other = RawItem(ref=ref("2", instance="production"), payload={})

    with pytest.raises(ValidationError, match="one source instance"):
        FetchPage(items=(item("1"), other), deleted=(), cursor="1", has_more=False)


def test_page_rejects_an_item_that_is_also_deleted() -> None:
    with pytest.raises(ValidationError, match="both"):
        FetchPage(items=(item("1"),), deleted=(ref("1"),), cursor="1", has_more=False)


def test_page_with_more_to_read_needs_a_cursor() -> None:
    with pytest.raises(ValidationError, match="cursor"):
        FetchPage(items=(item("1"),), deleted=(), cursor=None, has_more=True)


def test_payload_is_a_read_only_copy() -> None:
    payload = {"subject": "before", "tags": ["a"], "user": {"name": "x"}}
    raw = RawItem(ref=ref("1"), payload=payload)

    payload["tags"].append("b")  # type: ignore[attr-defined]

    assert raw.payload["tags"] == ("a",)
    with pytest.raises(TypeError):
        raw.payload["subject"] = "after"  # type: ignore[index]
    with pytest.raises(TypeError):
        raw.payload["user"]["name"] = "after"  # type: ignore[index]


def test_nested_payload_survives_json_and_a_changed_copy() -> None:
    raw = RawItem(ref=ref("1"), payload={"tags": ["a", {"b": [1]}]})

    assert RawItem.model_validate_json(raw.model_dump_json()) == raw
    assert raw.model_copy(update={"ref": ref("2")}).payload == raw.payload


def test_payload_nested_too_deeply_is_rejected() -> None:
    payload: dict[str, object] = {}
    for _ in range(5000):
        payload = {"a": payload}

    with pytest.raises(ValidationError, match="nested"):
        RawItem.model_validate({"ref": ref("1"), "payload": payload})


def test_payload_is_left_out_of_the_printed_form() -> None:
    assert "secret-value" not in repr(RawItem(ref=ref("1"), payload={"password": "secret-value"}))


def test_command_needs_a_key() -> None:
    with pytest.raises(ValidationError, match="key"):
        command_with({}, key=" ")


@pytest.mark.parametrize("seconds", [-1, float("nan"), float("inf")])
def test_retry_delay_must_be_a_real_wait(seconds: float) -> None:
    with pytest.raises(ValueError, match="retry_after"):
        TemporaryConnectorError("busy", retry_after=seconds)


@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")])
def test_payload_refuses_a_number_that_json_does_not_have(number: float) -> None:
    with pytest.raises(ValidationError, match="NaN or an infinite number"):
        RawItem(ref=ref("1"), payload={"user": {"scores": [1.5, number]}})


def test_a_receipt_shortens_an_id_that_is_too_long() -> None:
    def receipt(source_id: str) -> ActionReceipt:
        return ActionReceipt.model_validate(
            {
                "ref": {"source": "tickets", "instance": "é" * 64, "source_id": source_id},
                "already_done": False,
            }
        )

    fits, long, other = receipt("7" * 512), receipt("7" * 513), receipt("7" * 514)

    assert fits.ref.source_id == "7" * 512
    assert len(long.ref.source_id) == 512
    assert re.fullmatch(r"7+ \[shortened, sha256 [0-9a-f]{16}\]", long.ref.source_id)
    assert re.fullmatch(r"é+ \[shortened, sha256 [0-9a-f]{16}\]", long.ref.instance)
    # Two items never get the same id.
    assert long.ref != other.ref
    assert receipt("7" * 513) == long
    assert ActionReceipt.model_validate_json(long.model_dump_json()) == long


LEFT_OUT = {"size_bytes": 600_000, "sha256": "0" * 64}


def test_a_receipt_with_nothing_left_out_is_written_as_before() -> None:
    # Exactly these keys: an older version refuses a receipt with a key that it does not know.
    receipt = ActionReceipt(ref=ref("1"), already_done=False, previous={"a": 1})

    expected = {
        "ref": {"source": "tickets", "instance": "lab", "source_id": "1"},
        "already_done": False,
        "previous": {"a": 1},
    }
    assert receipt.model_dump(mode="json") == expected
    assert json.loads(receipt.model_dump_json()) == expected


def test_old_values_win_over_the_note_that_they_were_left_out() -> None:
    receipt = ActionReceipt.model_validate(
        {
            "ref": ref("1"),
            "already_done": False,
            "previous": {"a": 1},
            "previous_left_out": LEFT_OUT,
        }
    )

    assert receipt == ActionReceipt(ref=ref("1"), already_done=False, previous={"a": 1})


def test_a_note_without_old_values_is_kept() -> None:
    receipt = ActionReceipt.model_validate(
        {"ref": ref("1"), "already_done": False, "previous": None, "previous_left_out": LEFT_OUT}
    )

    assert receipt.model_dump()["previous_left_out"] == LEFT_OUT


@pytest.mark.parametrize("part", [" ", None, b"lab", "\x00"])
def test_an_id_is_kept_when_the_instance_cannot_be_read(part: object) -> None:
    receipt = ActionReceipt.model_validate(
        {"ref": {"source": "tickets", "instance": part, "source_id": "7"}, "already_done": False}
    )

    assert receipt.ref == SourceRef(source="tickets", instance="[left out]", source_id="7")
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.places == ("ref.instance",)


def _receipt(previous: object, source_id: object = "1") -> ActionReceipt:
    return ActionReceipt.model_validate(
        {
            "ref": {"source": "tickets", "instance": "lab", "source_id": source_id},
            "already_done": False,
            "previous": previous,
        }
    )


def _nested(levels: int) -> dict[str, object]:
    value: dict[str, object] = {}
    for _ in range(levels):
        value = {"a": value}
    return value


def _holding_itself() -> dict[str, object]:
    # Twice, because following both at every level would take more than four billion steps.
    value: dict[str, object] = {}
    value.update({"first": value, "second": [value]})
    return value


UNSTORABLE = {
    "broken character": "secret \ud800",
    "not a number": float("nan"),
    "infinite": float("-inf"),
    "bytes": b"\x00\xff",
    "too many digits": 10**4300,
    "too many digits below zero": -(10**4300),
    "set": {1, 2},
    "time": datetime(2027, 1, 2, tzinfo=UTC),
    "object": object(),
}


@pytest.mark.parametrize("value", UNSTORABLE.values(), ids=UNSTORABLE)
def test_only_the_value_that_cannot_be_stored_is_left_out(value: object) -> None:
    receipt = _receipt({"kept": 1, "gone": value, "rows": [{"kept": "a"}, {"gone": value}, value]})

    assert receipt.model_dump(mode="json")["previous"] == {
        "kept": 1,
        "rows": [{"kept": "a"}, {}, None],
    }
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.count == 3
    assert receipt.values_left_out.places == (
        "previous.gone",
        "previous.rows[1].gone",
        "previous.rows[2]",
    )
    assert ActionReceipt.model_validate_json(receipt.model_dump_json()) == receipt
    assert receipt.model_copy(update={"already_done": False}) == receipt


@pytest.mark.parametrize(
    ("name", "place"),
    [
        ("\ud800", r"previous.rows[0].\ud800"),
        (7, "previous.rows[0].<int>"),
        (b"secret", "previous.rows[0].<bytes>"),
        (None, "previous.rows[0].<NoneType>"),
    ],
)
def test_a_name_that_cannot_be_stored_is_left_out_with_its_value(name: object, place: str) -> None:
    receipt = _receipt({"rows": [{name: "old", "kept": 1}]})

    assert receipt.model_dump(mode="json")["previous"] == {"rows": [{"kept": 1}]}
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.places == (place,)


def test_old_values_keep_32_levels_and_lose_only_what_is_deeper() -> None:
    fits, deep = _receipt(_nested(MAX_DEPTH) | {"b": 1}), _receipt(_nested(5000) | {"b": 1})

    assert fits.values_left_out is None
    assert deep.previous == _receipt(_nested(MAX_DEPTH - 1) | {"b": 1}).previous
    assert deep.values_left_out is not None
    assert deep.values_left_out.count == 1


def test_a_structure_that_holds_itself_is_cut_where_it_starts_again() -> None:
    receipt = _receipt({"kept": 1, "loop": _holding_itself()})

    assert receipt.model_dump(mode="json")["previous"] == {"kept": 1, "loop": {"second": [None]}}
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.places == (
        "previous.loop.first",
        "previous.loop.second[0]",
    )


def test_a_value_used_twice_is_not_taken_for_one_that_holds_itself() -> None:
    shared = {"a": 1}

    assert _receipt({"one": shared, "two": [shared, shared]}).values_left_out is None


def _doubled(levels: int) -> object:
    value: object = "x"
    for _ in range(levels):
        value = [value, value]
    return value


@pytest.mark.parametrize(
    "rows",
    [
        _doubled(MAX_DEPTH - 1),
        ["x" * 1_000_000] * 5000,
        [{"x" * 1_000_000: 1}] * 5000,
        [{number.to_bytes(3): 1 for number in range(200_000)}] * 100,
    ],
    ids=["lists", "texts", "names", "names left out"],
)
def test_a_small_structure_that_grows_beyond_measure_is_left_out(rows: object) -> None:
    receipt = _receipt({"kept": 1, "rows": rows})

    assert receipt.previous is None
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.places == ("previous",)


@pytest.mark.parametrize("letter", ["😀", "é", "\x01", '"'])
def test_the_size_of_old_values_is_counted_as_json(letter: str) -> None:
    rows = ["x" * 1000] * 19_000

    assert without_unstorable({"rows": rows}, "previous").left_out == 0
    assert without_unstorable({"rows": [letter * 1000] * 19_000}, "previous").value is None


def test_values_of_every_kind_are_counted_with_their_json_size() -> None:
    row = [None, True, False, 1, -7, 1.5, -1e-300, "é", {"a": []}]
    counted = _Cleaner()

    counted.clean([row] * 1000, _Place(None, ""), depth=0, inside=frozenset())

    size = len(json.dumps([row] * 1000))
    assert size <= counted._size <= size * 1.3


@pytest.mark.parametrize("previous", [b"old", float("nan"), ["a"], "text", 7])
def test_old_values_that_are_no_object_are_left_out(previous: object) -> None:
    receipt = _receipt(previous)

    assert receipt.previous is None
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.places == ("previous",)


def test_the_list_of_places_stays_small() -> None:
    receipt = _receipt({f"{number}{'é' * 500}": {1} for number in range(5000)})

    assert receipt.values_left_out is not None
    assert receipt.values_left_out.count == 5000
    assert len(receipt.values_left_out.places) == MAX_PLACES
    assert {len(place) for place in receipt.values_left_out.places} == {MAX_PLACE_LENGTH}


def test_an_id_with_a_character_that_cannot_be_stored_says_so() -> None:
    first, second = _receipt(None, "4\x002\ud800"), _receipt(None, "42\x00")

    for receipt in (first, second):
        assert re.fullmatch(
            r"42 \[characters left out, sha256 [0-9a-f]{16}\]", receipt.ref.source_id
        )
        assert receipt.values_left_out is not None
        assert receipt.values_left_out.places == ("ref.source_id",)
        assert ActionReceipt.model_validate_json(receipt.model_dump_json()) == receipt
    # Two items never get the same id.
    assert first.ref != second.ref


def test_an_id_that_is_too_long_and_cannot_be_stored_says_both() -> None:
    source_id = _receipt(None, "7\x00" * 9000).ref.source_id

    assert len(source_id) == 512
    assert re.fullmatch(r"7+ \[characters left out, shortened, sha256 [0-9a-f]{16}\]", source_id)


@pytest.mark.parametrize("source_id", [b"42", float("nan"), {42}])
def test_an_id_that_cannot_be_read_at_all_leaves_a_receipt_without_a_reference(
    source_id: object,
) -> None:
    receipt = _receipt({"kept": 1}, source_id)

    assert receipt.ref is None
    assert receipt.previous == {"kept": 1}
    assert receipt.values_left_out is not None
    assert receipt.values_left_out.places == ("ref.source_id",)


def test_the_text_of_a_uuid_is_an_id() -> None:
    number = uuid4()

    receipt = _receipt(None, number)

    assert receipt == _receipt(None, str(number))
    assert receipt.ref is not None


class _Odd:
    def __repr__(self) -> str:
        return "item\x0042\n\ud800\u202e" + "x" * 9000


class _Broken:
    def __repr__(self) -> str:
        raise RuntimeError


@pytest.mark.parametrize(
    ("source_id", "text"),
    [
        (b"INC-42", r"b'INC-42'"),
        (42.5, r"42\.5"),
        (float("nan"), "nan"),
        (True, "True"),
        ({"number": 42}, r"\{'number': 42\}"),
        (b"4" * 9000, r"b'4+.*\.\.\..*'"),
        (_Odd(), r"item.*42.*"),
        (_Broken(), r"<_Broken instance>"),
    ],
    ids=["bytes", "float", "nan", "true", "dict", "long", "odd", "broken"],
)
def test_something_that_cannot_be_an_id_is_shown_to_a_person(source_id: object, text: str) -> None:
    receipt = _receipt({"kept": 1}, source_id)

    assert receipt.ref is None
    assert receipt.unusable_id is not None
    assert re.fullmatch(text, receipt.unusable_id)
    assert len(receipt.unusable_id) <= 100
    assert receipt.unusable_id.isprintable()
    assert ActionReceipt.model_validate_json(receipt.model_dump_json()) == receipt


@pytest.mark.parametrize("source_id", [None, "", " ", "\x00", "7"])
def test_an_id_that_is_text_or_missing_has_no_text_beside_it(source_id: object) -> None:
    assert "unusable_id" not in _receipt(None, source_id).model_dump()


@pytest.mark.parametrize("name", ["not a number", "infinite", "bytes", "set", "time", "object"])
def test_a_command_and_a_payload_still_refuse_a_value_that_json_does_not_have(name: str) -> None:
    with pytest.raises(ValidationError):
        command_with({"a": UNSTORABLE[name]})
    with pytest.raises(ValidationError):
        RawItem.model_validate({"ref": ref("1"), "payload": {"a": UNSTORABLE[name]}})
