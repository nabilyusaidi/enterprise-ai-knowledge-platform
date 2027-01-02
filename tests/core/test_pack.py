import asyncio
import secrets
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta

import pytest
from attached_errors import text_of_error_and_attached
from pydantic import BaseModel, ValidationError

from knowledge_platform.core import (
    AccessLabelError,
    ActionSpec,
    Check,
    CheckError,
    CheckInput,
    Checklist,
    CheckPlan,
    Conclusion,
    Connector,
    Document,
    FetchPage,
    FieldList,
    FieldSpec,
    FieldType,
    Filter,
    FilterOperator,
    MappingError,
    Pack,
    PackRegistry,
    PackSettingsError,
    PackSource,
    RawItem,
    Record,
    RecordCount,
    RecordQuery,
    SourceRef,
    Tool,
    ToolContext,
    ToolResult,
    UnknownPartError,
    Verdict,
)

NOW = datetime(2026, 12, 24, 3, 0, tzinfo=UTC)
LABELS = frozenset({"soc"})


class FakeConnector:
    def __init__(self, source: str, instance: str) -> None:
        self.source = source
        self.instance = instance

    async def fetch(self, cursor: str | None) -> FetchPage:
        raw = raw_reading({"sensor": "door-1", "value": 7}, source=self.source)
        return FetchPage(items=(raw,), deleted=(), cursor="1", has_more=False)


def raw_reading(payload: dict[str, object], source: str = "sensors") -> RawItem:
    ref = SourceRef(source=source, instance="lab", source_id="1")
    return RawItem.model_validate({"ref": ref, "payload": payload})


def to_record(raw: RawItem) -> Record:
    return Record(
        ref=raw.ref,
        kind="reading",
        title=f"Reading from {raw.payload['sensor']}",
        occurred_at=NOW,
        access_label="soc",
        fields={"sensor": raw.payload["sensor"], "value": raw.payload["value"]},
    )


def to_document(raw: RawItem) -> Document:
    return Document(
        ref=raw.ref,
        kind="manual",
        title="Manual",
        updated_at=NOW,
        access_label="soc",
        text=str(raw.payload["text"]),
    )


READINGS = PackSource(
    source="sensors",
    item_type=Record,
    mapping=to_record,
    field_list=FieldList(
        specs=(
            FieldSpec(name="sensor", type=FieldType.TEXT, description="Sensor", filterable=True),
            FieldSpec(name="value", type=FieldType.INTEGER, description="Value", filterable=True),
        )
    ),
)
MANUALS = PackSource(source="manuals", item_type=Document, mapping=to_document)


def given_to(record: Record, access_labels: frozenset[str] = LABELS) -> CheckInput:
    return CheckInput(record=record, checked_at=NOW, access_labels=access_labels)


def same_sensor(given: CheckInput) -> CheckPlan:
    record = given.record
    if "sensor" not in record.fields:
        return CheckPlan()
    query = RecordQuery(
        access_labels=given.access_labels,
        source="sensors",
        occurred_from=record.occurred_at - timedelta(days=30),
        filters=(
            Filter(field="sensor", operator=FilterOperator.EQUALS, value=record.fields["sensor"]),
        ),
        limit=20,
    )
    return CheckPlan(facts=("The sensor is indoors",), searches=(query, RecordCount(query=query)))


def advise(record: Record) -> Conclusion:
    return Conclusion(text=f"Nothing is written about {record.title}")


def what_to_do(given: CheckInput) -> CheckPlan:
    query = RecordQuery(
        access_labels=given.access_labels,
        source="manuals",
        kinds=frozenset({"manual"}),
        limit=3,
    )
    return CheckPlan(searches=(query,))


CHECKLIST = Checklist(
    source="sensors",
    kind="reading",
    checks=(
        Check(name="same_sensor", question="Does it often happen?", planner=same_sensor),
        Check(name="what_to_do", question="What does the manual say?", planner=what_to_do),
    ),
    verdicts=(
        Verdict(name="real", description="A real fault"),
        Verdict(name="noise", description="Nothing is wrong"),
    ),
    conclude=advise,
    instructions="Judge whether the reading is a real fault.",
)


class ResetInput(BaseModel):
    sensor: str


async def look_up(arguments: ResetInput, context: ToolContext) -> ToolResult:
    return ToolResult(summary=arguments.sensor, evidence=())


TOOL = Tool(name="look_up", description="Finds a sensor", input_type=ResetInput, run=look_up)
ACTION = ActionSpec(
    name="reset", source="sensors", description="Resets a sensor", input_type=ResetInput
)


def connect(settings: Mapping[str, str]) -> tuple[Connector, ...]:
    return (FakeConnector("sensors", settings["instance"]),)


def make_pack(**changes: object) -> Pack:
    values: dict[str, object] = {
        "name": "buildings",
        "description": "Watches sensors in buildings",
        "sources": (READINGS, MANUALS),
        "checklists": (CHECKLIST,),
        "question_instructions": "Answer questions about buildings.",
        "tools": (TOOL,),
        "actions": (ACTION,),
        "connect": connect,
    }
    return Pack.model_validate(values | changes)


def test_engine_gets_checked_records_without_knowing_the_pack() -> None:
    pack = make_pack()
    registry = PackRegistry(packs=(pack,))

    async def fetch_and_map() -> list[Record | Document]:
        items: list[Record | Document] = []
        for connector in pack.connectors({"instance": "lab"}):
            page = await connector.fetch(None)
            source = registry.source(connector.source)
            items = [*items, *(source.map(raw) for raw in page.items)]
        return items

    assert [item.title for item in asyncio.run(fetch_and_map())] == ["Reading from door-1"]


def test_a_pack_gives_the_conclusion_for_its_records() -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": "1"}))
    (checklist,) = make_pack().checklists

    assert checklist.conclusion_for(record) == Conclusion(
        text="Nothing is written about Reading from door-1"
    )


def test_one_pack_can_have_records_and_documents() -> None:
    raw = raw_reading({"text": "Turn it off."}, source="manuals")

    assert isinstance(make_pack().sources[1].map(raw), Document)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"sensor": "door-1"},
        {"sensor": "door-1", "value": "secret-value"},
        {"sensor": "door-1", "value": {"nested": "secret-value"}},
    ],
)
def test_an_item_that_cannot_be_mapped_is_one_clear_error(payload: dict[str, object]) -> None:
    raw = raw_reading(payload)

    with pytest.raises(MappingError) as caught:
        READINGS.map(raw)

    assert caught.value.ref == raw.ref
    assert "secret-value" not in str(caught.value)


@pytest.mark.parametrize(
    "error", [KeyError, RecursionError, StopIteration, OSError, AssertionError, SyntaxError]
)
def test_a_crash_in_the_mapping_does_not_escape(error: type[Exception]) -> None:
    def broken(raw: RawItem) -> Record:
        raise error("secret-value")

    with pytest.raises(MappingError, match=error.__name__) as caught:
        PackSource(source="sensors", item_type=Record, mapping=broken).map(raw_reading({}))

    assert "secret-value" not in str(caught.value)


def test_mapping_cannot_change_where_an_item_came_from() -> None:
    def move(raw: RawItem) -> Record:
        other = SourceRef(source="sensors", instance="production", source_id="1")
        return to_record(raw).model_copy(update={"ref": other})

    source = PackSource(
        source="sensors", item_type=Record, mapping=move, field_list=READINGS.field_list
    )

    with pytest.raises(MappingError, match="ref"):
        source.map(raw_reading({"sensor": "door-1", "value": 7}))


def test_mapping_refuses_an_item_of_another_source() -> None:
    with pytest.raises(MappingError, match="sensors"):
        READINGS.map(raw_reading({"text": "x"}, source="manuals"))


def test_check_turns_a_record_into_searches() -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    plan = CHECKLIST.checks[0].plan(given_to(record))

    assert plan.facts == ("The sensor is indoors",)
    assert [type(search) for search in plan.searches] == [RecordQuery, RecordCount]
    assert plan.applies


@pytest.mark.parametrize(
    "parts",
    [
        {"searches": 2, "descriptions": ("One",)},
        {"descriptions": ("One",)},
        {"problem": "KeyError"},
        {"facts": ("It failed",), "searches": 2, "problem": "KeyError"},
    ],
)
def test_the_parts_of_a_plan_fit_together(parts: dict[str, object]) -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))
    searches = CHECKLIST.checks[0].plan(given_to(record)).searches

    with pytest.raises(ValidationError):
        CheckPlan(**parts | {"searches": searches if "searches" in parts else ()})


def test_check_without_its_field_does_not_apply() -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": 7})).model_copy(
        update={"fields": {}}
    )

    assert not CHECKLIST.checks[0].plan(given_to(record)).applies


def ordered(order: Callable[[Record], object]) -> Checklist:
    return CHECKLIST.model_copy(update={"order": order})


def test_a_checklist_can_order_its_checks_for_each_record() -> None:
    def warm_first(record: Record) -> tuple[str, ...]:
        names = ("same_sensor", "what_to_do")
        return names[::-1] if record.fields["value"] > 30 else names

    def names(checklist: Checklist, value: int) -> list[str]:
        record = to_record(raw_reading({"sensor": "door-1", "value": value}))
        return [check.name for check in checklist.checks_for(record)]

    assert names(ordered(warm_first), 31) == ["what_to_do", "same_sensor"]
    assert names(ordered(warm_first), 30) == ["same_sensor", "what_to_do"]
    assert names(CHECKLIST, 31) == ["same_sensor", "what_to_do"]


@pytest.mark.parametrize(
    "names",
    [
        (),
        ("same_sensor",),
        ("same_sensor", "same_sensor"),
        ("same_sensor", "what_to_do", "what_to_do"),
        ("same_sensor", "unknown"),
        ("same_sensor", ["what_to_do"]),
        None,
        # A set has no order of its own.
        {"same_sensor", "what_to_do"},
        frozenset({"same_sensor", "what_to_do"}),
    ],
)
def test_an_order_must_name_every_check_once(names: object) -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    with pytest.raises(CheckError, match="order of the checks"):
        ordered(lambda given: names).checks_for(record)


def test_an_order_that_crashes_attaches_nothing_to_its_error() -> None:
    sensor = secrets.token_urlsafe()
    record = to_record(raw_reading({"sensor": sensor, "value": 7}))

    def broken(given: Record) -> tuple[str, ...]:
        raise KeyError(given.fields["sensor"])

    with pytest.raises(CheckError, match="KeyError") as caught:
        ordered(broken).checks_for(record)

    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
    assert sensor not in text_of_error_and_attached(caught.value)


@pytest.mark.parametrize("planner", [same_sensor, what_to_do])
def test_check_cannot_search_with_more_labels_than_the_person_has(
    planner: Callable[[CheckInput], CheckPlan],
) -> None:
    def widen(given: CheckInput) -> CheckPlan:
        return planner(given.model_copy(update={"access_labels": LABELS | {"hr"}}))

    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    with pytest.raises(AccessLabelError):
        Check(name="widen", question="Too much?", planner=widen).plan(given_to(record))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"sources": ()}, "sources"),
        ({"sources": (READINGS, READINGS)}, "sensors"),
        ({"sources": (MANUALS,), "actions": ()}, "checklist"),
        ({"sources": (MANUALS,), "checklists": ()}, "action"),
        ({"checklists": (CHECKLIST, CHECKLIST)}, "reading"),
        ({"tools": (TOOL, TOOL)}, "look_up"),
        ({"actions": (ACTION, ACTION)}, "reset"),
        ({"actions": (ACTION.model_copy(update={"name": "look_up"}),)}, "look_up"),
        ({"name": "Buildings"}, "name"),
        ({"question_instructions": " "}, "question_instructions"),
    ],
)
def test_a_pack_that_does_not_fit_together_is_rejected(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        make_pack(**changes)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"checks": ()}, "checks"),
        ({"checks": (CHECKLIST.checks[0], CHECKLIST.checks[0])}, "same_sensor"),
        ({"verdicts": (CHECKLIST.verdicts[0],)}, "verdicts"),
        ({"verdicts": (CHECKLIST.verdicts[0], CHECKLIST.verdicts[0])}, "real"),
    ],
)
def test_a_checklist_that_does_not_fit_together_is_rejected(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        CHECKLIST.model_copy(update=changes)


@pytest.mark.parametrize(
    "connectors",
    [
        (FakeConnector("unknown", "lab"),),
        (FakeConnector("sensors", "lab"), FakeConnector("sensors", "lab")),
    ],
)
def test_connectors_must_fit_the_pack(connectors: tuple[Connector, ...]) -> None:
    pack = make_pack(connect=lambda settings: connectors)

    with pytest.raises(ValueError, match=connectors[0].source):
        pack.connectors({})


def test_registry_finds_each_part_by_name() -> None:
    registry = PackRegistry(packs=(make_pack(),))
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    assert registry.source("sensors") == READINGS
    assert registry.action("reset") == ACTION
    assert registry.checklist(record) == CHECKLIST


def test_registry_reports_what_no_enabled_pack_has() -> None:
    registry = PackRegistry(packs=(make_pack(checklists=()),))
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    with pytest.raises(UnknownPartError, match="tickets"):
        registry.source("tickets")
    with pytest.raises(UnknownPartError, match="block"):
        registry.action("block")
    with pytest.raises(UnknownPartError, match="reading"):
        registry.checklist(record)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({}, "buildings"),
        ({"name": "other"}, "sensors"),
        (
            {
                "name": "other",
                "sources": (MANUALS.model_copy(update={"source": "other"}),),
                "checklists": (),
                "actions": (),
            },
            "look_up",
        ),
    ],
)
def test_enabled_packs_cannot_clash(changes: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        PackRegistry(packs=(make_pack(), make_pack(**changes)))


@pytest.mark.parametrize("result", [None, {"title": "x"}])
def test_mapping_must_return_the_declared_type(result: object) -> None:
    source = PackSource(source="sensors", item_type=Record, mapping=lambda raw: result)

    with pytest.raises(MappingError, match="Record"):
        source.map(raw_reading({}))


def test_document_from_a_record_source_is_rejected() -> None:
    source = READINGS.model_copy(update={"mapping": to_document})

    with pytest.raises(MappingError, match="Record"):
        source.map(raw_reading({"text": "x"}))


def test_mapping_error_counts_unknown_names_and_stays_short() -> None:
    def copy_everything(raw: RawItem) -> Record:
        good = to_record(raw_reading({"sensor": "door-1", "value": 7}))
        return good.model_copy(update={"fields": dict(raw.payload)})

    source = READINGS.model_copy(update={"mapping": copy_everything})
    names = {f"password=hunter2 \n {number}": 1 for number in range(1000)}

    with pytest.raises(MappingError, match="1000 undeclared fields") as caught:
        source.map(raw_reading(names))

    assert "hunter2" not in str(caught.value)
    assert "\n" not in str(caught.value)


def test_mapping_error_shortens_a_long_id() -> None:
    ref = SourceRef(source="sensors", instance="lab", source_id="x" * 512)

    with pytest.raises(MappingError) as caught:
        READINGS.map(RawItem(ref=ref, payload={}))

    assert len(str(caught.value)) < 500
    assert caught.value.ref == ref


def test_unknown_key_given_to_an_item_is_not_repeated() -> None:
    def pass_through(raw: RawItem) -> Record:
        return Record.model_validate({"ref": raw.ref, **raw.payload})

    source = READINGS.model_copy(update={"mapping": pass_through})

    with pytest.raises(MappingError) as caught:
        source.map(raw_reading({"password=hunter2": 1}))

    assert "hunter2" not in str(caught.value)
    assert "title" in str(caught.value)


def test_a_crash_in_a_check_names_the_check_only() -> None:
    def broken(given: CheckInput) -> CheckPlan:
        raise KeyError("secret-value")

    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    with pytest.raises(CheckError, match=r"broken_check.*KeyError") as caught:
        Check(name="broken_check", question="Why?", planner=broken).plan(given_to(record))

    assert "secret-value" not in str(caught.value)


@pytest.mark.parametrize("result", [None, {"facts": ("x",)}, "a plan"])
def test_a_check_must_return_a_plan(result: object) -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    with pytest.raises(CheckError, match="broken_check"):
        Check(name="broken_check", question="Why?", planner=lambda given: result).plan(
            given_to(record)
        )


def test_check_refuses_a_record_the_person_may_not_see() -> None:
    record = to_record(raw_reading({"sensor": "door-1", "value": 7}))

    with pytest.raises(AccessLabelError):
        CHECKLIST.checks[0].plan(given_to(record, frozenset({"hr"})))


def test_missing_setting_names_the_pack_and_the_setting() -> None:
    with pytest.raises(PackSettingsError, match=r"buildings.*instance"):
        make_pack().connectors({})


def test_wrong_setting_is_reported_without_its_value() -> None:
    def broken(settings: Mapping[str, str]) -> tuple[Connector, ...]:
        raise ValueError(settings["token"])

    with pytest.raises(PackSettingsError, match="ValueError") as caught:
        make_pack(connect=broken).connectors({"token": "secret-value"})

    assert "secret-value" not in str(caught.value)


def read_port_as_number(settings: Mapping[str, str]) -> tuple[Connector, ...]:
    int(settings["port"])
    return ()


def read_port_then_report_it_missing(settings: Mapping[str, str]) -> tuple[Connector, ...]:
    try:
        return read_port_as_number(settings)
    except ValueError:
        raise KeyError("port")  # noqa: B904


@pytest.mark.parametrize(
    ("connect", "message"),
    [
        (read_port_as_number, r"^buildings: ValueError at test_pack\.py:\d+$"),
        (read_port_then_report_it_missing, "^buildings: missing setting 'port'$"),
    ],
)
def test_a_password_in_the_wrong_setting_is_not_attached(
    connect: Callable[[Mapping[str, str]], tuple[Connector, ...]], message: str
) -> None:
    password = secrets.token_urlsafe(48)

    with pytest.raises(PackSettingsError, match=message) as caught:
        make_pack(connect=connect).connectors({"port": password})

    assert password not in text_of_error_and_attached(caught.value)


def test_connectors_from_a_generator_are_not_lost() -> None:
    pack = make_pack(connect=lambda settings: (FakeConnector("sensors", n) for n in ("a", "b")))

    assert [connector.instance for connector in pack.connectors({})] == ["a", "b"]


def test_registry_needs_a_pack() -> None:
    with pytest.raises(ValidationError, match="packs"):
        PackRegistry(packs=())
