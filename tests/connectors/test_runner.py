import asyncio
import logging
from collections.abc import Callable
from collections.abc import Set as AbstractSet

import pytest

from knowledge_platform.connectors import (
    MappedPage,
    PageRefusedError,
    PageStore,
    ReadResult,
    StoredPage,
    read_source,
)
from knowledge_platform.core import (
    Connector,
    ConnectorError,
    Document,
    FetchPage,
    MappingError,
    PackSource,
    PositionMovedError,
    RawItem,
    Record,
    SourceRef,
    TemporaryConnectorError,
)

pytestmark = pytest.mark.anyio

SECRET = "hunter2"  # noqa: S105 - stands for source text that must never be logged


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def _ref(source_id: str, *, source: str = "tickets", instance: str = "lab") -> SourceRef:
    return SourceRef(source=source, instance=instance, source_id=source_id)


def _page(
    *ids: str, cursor: str | None, more: bool = False, deleted: tuple[str, ...] = ()
) -> FetchPage:
    """An id that starts with "bad" cannot be mapped."""
    return FetchPage(
        items=tuple(RawItem(ref=_ref(name), payload={"text": SECRET}) for name in ids),
        deleted=tuple(_ref(name) for name in deleted),
        cursor=cursor,
        has_more=more,
    )


def _map(raw: RawItem) -> Record:
    if raw.ref.source_id.startswith("bad"):
        raise RuntimeError(raw.payload["text"])
    return Record(ref=raw.ref, kind="ticket", title="A", access_label="soc", occurred_at=None)


SOURCE = PackSource(source="tickets", item_type=Record, mapping=_map)


class FakeConnector:
    """Gives the page, or raises the error, that belongs to each cursor."""

    source = "tickets"
    instance = "lab"

    def __init__(self, answers: dict[str | None, FetchPage | Exception]) -> None:
        self._answers = answers
        self.cursors: list[str | None] = []

    async def fetch(self, cursor: str | None) -> FetchPage:
        self.cursors.append(cursor)
        assert len(self.cursors) < 50, "the reading loop does not end"
        answer = self._answers[cursor]
        if isinstance(answer, Exception):
            raise answer
        return answer


class MemoryStore:
    def __init__(self, position: str | None = None) -> None:
        self.position = position
        self.pages: list[MappedPage] = []
        self.removals: list[tuple[str, str, type, set[str]]] = []

    async def load_position(self, source: str, instance: str) -> str | None:
        assert (source, instance) == ("tickets", "lab")
        return self.position

    async def store_page(self, page: MappedPage) -> StoredPage:
        if page.expected != self.position:
            raise PositionMovedError
        self.pages.append(page)
        if page.cursor is not None:
            self.position = page.cursor
        return StoredPage(changed=len(page.items) + len(page.deleted))

    async def remove_missing(
        self,
        source: str,
        instance: str,
        item_type: type[Record] | type[Document],
        kept: AbstractSet[str],
        *,
        expected: str | None,
    ) -> int:
        if expected != self.position:
            raise PositionMovedError
        self.removals.append((source, instance, item_type, set(kept)))
        return 7


def _answers_once(*values: bool) -> Callable[[], bool]:
    remaining = iter(values)
    return lambda: next(remaining)


async def test_reads_every_page_from_the_saved_position() -> None:
    connector = FakeConnector(
        {"1": _page("a", "b", cursor="2", more=True), "2": _page("c", cursor="3", deleted=("d",))}
    )
    store = MemoryStore("1")
    as_connector: Connector = connector
    as_store: PageStore = store

    result = await read_source(as_connector, SOURCE, as_store)

    assert result == ReadResult(pages=2, stored=4, removed=0, skipped=0, completed=True)
    assert [(page.expected, page.cursor) for page in store.pages] == [("1", "2"), ("2", "3")]
    assert [item.ref.source_id for item in store.pages[0].items] == ["a", "b"]
    assert store.pages[1].deleted == (_ref("d"),)
    assert store.pages[0].item_type is Record


async def test_from_the_start_still_expects_the_saved_position() -> None:
    connector = FakeConnector({None: _page("a", cursor="1", more=True), "1": _page(cursor="2")})
    store = MemoryStore("9")

    await read_source(connector, SOURCE, store, from_start=True)

    assert connector.cursors == [None, "1"]
    assert [page.expected for page in store.pages] == ["9", "1"]


async def test_a_page_without_a_cursor_is_stored_and_leaves_the_position() -> None:
    connector = FakeConnector({"1": _page("a", cursor=None)})
    store = MemoryStore("1")

    result = await read_source(connector, SOURCE, store)

    assert (result.stored, store.position) == (1, "1")


@pytest.mark.parametrize("cursor", ["1", None])
async def test_a_page_with_nothing_new_is_not_stored(cursor: str | None) -> None:
    store = MemoryStore("1")

    result = await read_source(FakeConnector({"1": _page(cursor=cursor)}), SOURCE, store)

    assert result == ReadResult(pages=1, stored=0, removed=0, skipped=0, completed=True)
    assert store.pages == []


async def test_stops_between_pages_only() -> None:
    connector = FakeConnector(
        {None: _page("a", cursor="1", more=True), "1": _page("b", cursor="2", more=True)}
    )
    store = MemoryStore()

    result = await read_source(connector, SOURCE, store, should_stop=_answers_once(False, True))

    assert (result.pages, result.completed) == (2, False)
    assert store.position == "2"


async def test_the_last_page_completes_the_read_also_when_asked_to_stop() -> None:
    connector = FakeConnector({None: _page("a", cursor="1")})

    result = await read_source(connector, SOURCE, MemoryStore(), should_stop=lambda: True)

    assert result.completed


async def test_a_fetch_over_the_limit_is_a_temporary_error() -> None:
    class SlowConnector(FakeConnector):
        async def fetch(self, cursor: str | None) -> FetchPage:
            await asyncio.sleep(60)
            return await super().fetch(cursor)

    with pytest.raises(TemporaryConnectorError, match="took too long"):
        await read_source(SlowConnector({}), SOURCE, MemoryStore(), fetch_limit_seconds=0.01)


@pytest.mark.parametrize(
    "error",
    [
        TemporaryConnectorError("busy", retry_after=9),
        ConnectorError("refused"),
        TimeoutError("its own"),
    ],
)
async def test_an_error_of_the_connector_passes_through(error: Exception) -> None:
    store = MemoryStore()
    connector = FakeConnector({None: _page("a", cursor="1", more=True), "1": error})

    with pytest.raises(type(error)) as caught:
        await read_source(connector, SOURCE, store)

    assert caught.value is error
    assert store.position == "1"


async def test_an_item_that_the_store_refuses_is_reported_and_reading_goes_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class PickyStore(MemoryStore):
        async def store_page(self, page: MappedPage) -> StoredPage:
            await super().store_page(page)
            refused = tuple(MappingError(item.ref, "is too long") for item in page.items)
            return StoredPage(changed=0, refused=refused)

    store = PickyStore()

    result = await read_source(
        FakeConnector({None: _page("a", "bad-1", cursor="1", more=True), "1": _page(cursor="2")}),
        SOURCE,
        store,
    )

    assert (result.stored, result.skipped, result.completed) == (0, 2, True)
    assert "'tickets' 'lab' 'a': is too long" in caplog.text
    assert store.position == "2"


async def test_an_error_of_the_store_passes_through() -> None:
    class MovedStore(MemoryStore):
        async def store_page(self, page: MappedPage) -> StoredPage:
            raise PositionMovedError

    with pytest.raises(PositionMovedError):
        await read_source(FakeConnector({None: _page("a", cursor="1")}), SOURCE, MovedStore())


async def test_an_item_that_cannot_be_mapped_is_reported_and_the_rest_is_stored(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = MemoryStore()

    result = await read_source(
        FakeConnector({None: _page("a", "bad-1", "b", cursor="1")}), SOURCE, store
    )

    assert (result.stored, result.skipped) == (2, 1)
    assert [item.ref.source_id for item in store.pages[0].items] == ["a", "b"]
    assert "bad-1" in caplog.text
    assert SECRET not in caplog.text


async def test_a_page_whose_items_all_failed_still_moves_the_position() -> None:
    store = MemoryStore()

    result = await read_source(FakeConnector({None: _page("bad", cursor="1")}), SOURCE, store)

    assert (result.stored, result.skipped, store.position) == (0, 1, "1")


async def test_many_skipped_items_give_a_limited_log(caplog: pytest.LogCaptureFixture) -> None:
    first = _page(*(f"bad-{number}" for number in range(15)), cursor="1", more=True)
    second = _page(*(f"bad-{number}" for number in range(15, 30)), cursor="2")

    with caplog.at_level(logging.WARNING):
        result = await read_source(
            FakeConnector({None: first, "1": second}), SOURCE, MemoryStore()
        )

    assert result.skipped == 30
    assert len(caplog.records) == 21
    assert "30" in caplog.records[-1].getMessage()


@pytest.mark.parametrize(
    "ref", [_ref("a", source="other"), _ref("a", instance="office")], ids=["source", "instance"]
)
@pytest.mark.parametrize("deleted", [False, True])
async def test_a_page_from_elsewhere_is_refused(ref: SourceRef, deleted: bool) -> None:
    page = FetchPage(
        items=() if deleted else (RawItem(ref=ref, payload={}),),
        deleted=(ref,) if deleted else (),
        cursor="1",
        has_more=False,
    )
    store = MemoryStore()

    with pytest.raises(PageRefusedError):
        await read_source(FakeConnector({None: page}), SOURCE, store)

    assert store.pages == []


async def test_a_cursor_that_does_not_move_is_refused() -> None:
    store = MemoryStore("1")

    with pytest.raises(PageRefusedError):
        await read_source(FakeConnector({"1": _page("a", cursor="1", more=True)}), SOURCE, store)

    assert store.pages == []


async def test_a_connector_of_another_source_is_an_error() -> None:
    other = SOURCE.model_copy(update={"source": "articles"})

    with pytest.raises(ValueError, match="articles"):
        await read_source(FakeConnector({}), other, MemoryStore())


async def test_removes_what_the_source_no_longer_has() -> None:
    connector = FakeConnector(
        {
            None: _page("a", "bad", "gone", cursor="1", more=True),
            "1": _page("b", cursor="2", deleted=("gone",)),
        }
    )
    store = MemoryStore("9")

    result = await read_source(connector, SOURCE, store, from_start=True, remove_missing=True)

    assert store.removals == [("tickets", "lab", Record, {"a", "bad", "b"})]
    assert result.removed == 7


async def test_removes_nothing_unless_asked() -> None:
    store = MemoryStore()

    await read_source(
        FakeConnector({None: _page("a", cursor="1")}), SOURCE, store, from_start=True
    )

    assert store.removals == []


async def test_a_read_that_stopped_early_removes_nothing() -> None:
    connector = FakeConnector({None: _page("a", cursor="1", more=True)})
    store = MemoryStore()

    result = await read_source(
        connector,
        SOURCE,
        store,
        from_start=True,
        remove_missing=True,
        should_stop=lambda: True,
    )

    assert not result.completed
    assert store.removals == []


async def test_removing_needs_a_read_from_the_start() -> None:
    with pytest.raises(ValueError, match="from_start"):
        await read_source(FakeConnector({}), SOURCE, MemoryStore(), remove_missing=True)


async def test_an_empty_source_never_empties_the_platform() -> None:
    store = MemoryStore("9")

    with pytest.raises(ConnectorError, match="no items"):
        await read_source(
            FakeConnector({None: _page(cursor="1")}),
            SOURCE,
            store,
            from_start=True,
            remove_missing=True,
        )

    assert store.removals == []


async def test_a_cursor_that_goes_round_in_circles_is_refused() -> None:
    connector = FakeConnector(
        {
            "1": _page("a", cursor="2", more=True),
            "2": _page("b", cursor="1", more=True),
        }
    )

    with pytest.raises(PageRefusedError):
        await read_source(connector, SOURCE, MemoryStore("1"))

    assert connector.cursors == ["1", "2"]
