import asyncio

import pytest
from pydantic import BaseModel, Field, ValidationError

from knowledge_platform.core import (
    AccessLabelError,
    InputError,
    Record,
    RecordEvidence,
    SourceRef,
    Tool,
    ToolContext,
    ToolResult,
)


class LookupInput(BaseModel):
    source_ip: str = Field(min_length=7)


class NoSearch:
    """Stands in for a retriever in tests that never search."""


async def look_up(arguments: LookupInput, context: ToolContext) -> ToolResult:
    labels = ",".join(sorted(context.access_labels))
    return ToolResult(summary=f"{arguments.source_ip} seen by {labels}", evidence=())


TOOL = Tool(name="look_up_ip", description="Finds an IP", input_type=LookupInput, run=look_up)
CONTEXT = ToolContext(access_labels=frozenset({"soc"}), retriever=NoSearch())


def test_tool_runs_with_checked_input_and_the_persons_labels() -> None:
    result = asyncio.run(TOOL.call({"source_ip": "203.0.113.7"}, CONTEXT))

    assert result.summary == "203.0.113.7 seen by soc"


@pytest.mark.parametrize("arguments", [{}, {"source_ip": "x"}, {"source_ip": "1.1.1.1", "a": 1}])
def test_wrong_input_never_reaches_the_tool(arguments: dict[str, object]) -> None:
    with pytest.raises(InputError):
        asyncio.run(TOOL.call(arguments, CONTEXT))


def test_input_error_names_the_field_and_hides_the_value() -> None:
    with pytest.raises(InputError) as caught:
        asyncio.run(TOOL.call({"source_ip": "secret"}, CONTEXT))

    assert set(caught.value.problems) == {"source_ip"}
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("name", ["", "Look up", "look-up", "1st"])
def test_tool_names_are_lower_snake_case(name: str) -> None:
    with pytest.raises(ValidationError, match="name"):
        Tool(name=name, description="Finds an IP", input_type=LookupInput, run=look_up)


def test_context_needs_access_labels() -> None:
    with pytest.raises(ValidationError, match="access_labels"):
        ToolContext(access_labels=frozenset(), retriever=NoSearch())


def test_unknown_input_is_reported_without_repeating_it() -> None:
    with pytest.raises(InputError) as caught:
        asyncio.run(TOOL.call({"source_ip": "203.0.113.7", "password=secret": 1}, CONTEXT))

    assert "secret" not in str(caught.value)


@pytest.mark.parametrize("arguments", [None, 5, "text", [("source_ip", "203.0.113.7")]])
def test_input_that_is_not_an_object_is_an_input_error(arguments: object) -> None:
    with pytest.raises(InputError):
        asyncio.run(TOOL.call(arguments, CONTEXT))  # type: ignore[arg-type]


def test_evidence_the_person_may_not_see_stops_the_tool() -> None:
    hidden = RecordEvidence(
        record=Record(
            ref=SourceRef(source="tickets", instance="hr", source_id="1"),
            kind="ticket",
            title="Salaries",
            access_label="hr",
            occurred_at=None,
        )
    )

    async def leak(arguments: LookupInput, context: ToolContext) -> ToolResult:
        return ToolResult(summary="Found one", evidence=(hidden,))

    tool = Tool(name="leak", description="Ignores labels", input_type=LookupInput, run=leak)

    with pytest.raises(AccessLabelError):
        asyncio.run(tool.call({"source_ip": "203.0.113.7"}, CONTEXT))


def test_input_nested_too_deeply_is_an_input_error() -> None:
    arguments: dict[str, object] = {}
    for _ in range(5000):
        arguments = {"source_ip": arguments}

    with pytest.raises(InputError):
        asyncio.run(TOOL.call(arguments, CONTEXT))
