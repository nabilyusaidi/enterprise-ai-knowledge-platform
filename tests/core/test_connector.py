import asyncio
import json
import re
from collections.abc import Mapping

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


def test_a_receipt_refuses_a_number_that_json_does_not_have() -> None:
    with pytest.raises(ValidationError, match="NaN or an infinite number"):
        ActionReceipt(ref=ref("1"), already_done=False, previous={"score": float("nan")})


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


@pytest.mark.parametrize("wrong", [" ", " " * 600, 7, None])
def test_a_receipt_still_needs_a_real_id(wrong: object) -> None:
    with pytest.raises(ValidationError, match="source_id"):
        ActionReceipt.model_validate(
            {
                "ref": {"source": "tickets", "instance": "lab", "source_id": wrong},
                "already_done": False,
            }
        )
