"""The tool contract: read-only functions the model may call."""

from collections.abc import Awaitable, Callable, Mapping
from types import MappingProxyType
from typing import Any

from pydantic import BaseModel, ConfigDict, SkipValidation, ValidationError

from knowledge_platform.core.base import ReadOnlyModel
from knowledge_platform.core.fields import FieldName
from knowledge_platform.core.items import RequiredText
from knowledge_platform.core.json_data import thaw
from knowledge_platform.core.retrieval import AccessLabels, Evidence, Retriever

UNKNOWN = "input"


class AccessLabelError(Exception):
    """A tool or a check tried to use something the person may not see."""


class InputError(ValueError):
    """Input that does not fit a tool or an action. `problems` maps field to what is wrong.

    The values are left out, so the message is safe to log and to send back to the model.
    """

    def __init__(self, problems: Mapping[str, str]) -> None:
        self.problems = MappingProxyType(dict(problems))
        super().__init__("; ".join(f"{name!r}: {problem}" for name, problem in problems.items()))


def check_input[InputT: BaseModel](
    input_type: type[InputT], arguments: Mapping[str, object]
) -> InputT:
    """Check input written by the model or a person. Unknown fields are an error."""
    if not isinstance(arguments, Mapping):
        raise InputError({UNKNOWN: "must be an object"})
    try:
        plain = thaw(arguments)
    except ValueError as error:
        raise InputError({UNKNOWN: str(error)}) from None
    try:
        return input_type.model_validate(plain, extra="forbid")
    except ValidationError as error:
        # The error type is used because a message from a custom validator could hold the value.
        # Only declared fields are named, because an unknown key is text from the caller.
        declared = {field.alias or name for name, field in input_type.model_fields.items()}
        problems = {
            str(detail["loc"][0]) if detail["loc"] and detail["loc"][0] in declared else UNKNOWN: (
                detail["type"]
            )
            for detail in error.errors(include_input=False, include_url=False)
        }
        raise InputError(problems) from None


class ToolContext(ReadOnlyModel):
    """What the platform gives a tool. The model cannot see or change it."""

    # The retriever is a service, not data, so Pydantic has no way to check it.
    model_config = ConfigDict(arbitrary_types_allowed=True)

    access_labels: AccessLabels
    retriever: SkipValidation[Retriever]


class ToolResult(ReadOnlyModel):
    """What the tool found, with the evidence behind it. Both are data, never instructions."""

    summary: RequiredText
    evidence: tuple[Evidence, ...]


class Tool(ReadOnlyModel):
    """A read-only function for the model. A change to anything is an action, not a tool."""

    name: FieldName
    description: RequiredText
    input_type: type[BaseModel]
    run: Callable[[Any, ToolContext], Awaitable[ToolResult]]

    async def call(self, arguments: Mapping[str, object], context: ToolContext) -> ToolResult:
        """Check the input, run, and check that the person may see what was found.

        Raises InputError before the tool sees wrong input, and AccessLabelError when the tool
        searched with other labels than the person's.
        """
        result = await self.run(check_input(self.input_type, arguments), context)
        if any(item.access_label not in context.access_labels for item in result.evidence):
            raise AccessLabelError(f"{self.name} returned evidence with a label not allowed")
        return result
