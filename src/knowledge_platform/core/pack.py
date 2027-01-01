"""The pack contract: everything one use case supplies, so the engine needs no code for it."""

from collections.abc import Callable, Mapping
from typing import Annotated, Self

from pydantic import Field, ValidationError, model_validator

from knowledge_platform.core.actions import ActionSpec
from knowledge_platform.core.base import ReadOnlyModel, describe_crash, reject_repeated
from knowledge_platform.core.connector import Connector, RawItem
from knowledge_platform.core.fields import FieldCheckError, FieldList, FieldName
from knowledge_platform.core.investigation import Checklist
from knowledge_platform.core.items import Document, Record, RequiredText, SourceRef
from knowledge_platform.core.tools import Tool

_ID_WIDTH = 100


class UnknownPartError(LookupError):
    """No enabled pack has the part that was asked for."""


class PackSettingsError(ValueError):
    """The connectors of a pack could not be created. The message leaves out the settings."""


class MappingError(ValueError):
    """One item could not be mapped. The runner skips and reports it, and goes on.

    The message leaves out the item's content, so it is safe to log.
    """

    def __init__(self, ref: SourceRef, problem: str) -> None:
        self.ref = ref
        super().__init__(
            f"{ref.source!r} {ref.instance!r} {ref.source_id[:_ID_WIDTH]!r}: {problem}"
        )


class PackSource(ReadOnlyModel):
    """One source of a pack: how its items are mapped, and which fields its records have."""

    source: RequiredText
    item_type: type[Record] | type[Document]
    mapping: Callable[[RawItem], Record | Document]
    field_list: FieldList = FieldList(specs=())

    def map(self, raw: RawItem) -> Record | Document:
        """Map one item and check the result. Every failure is a MappingError."""
        if raw.ref.source != self.source:
            raise MappingError(raw.ref, f"expected an item from {self.source!r}")
        try:
            item = self.mapping(raw)
        except ValidationError as error:
            raise MappingError(raw.ref, _describe_item_problem(error)) from None
        except Exception as error:  # noqa: BLE001
            # Source data decides what the mapping meets, so no odd item may stop the rest.
            raise MappingError(raw.ref, f"the mapping failed: {describe_crash(error)}") from None
        if not isinstance(item, self.item_type):
            raise MappingError(raw.ref, f"the mapping did not return a {self.item_type.__name__}")
        if item.ref != raw.ref:
            raise MappingError(raw.ref, "the mapping changed the ref")
        if isinstance(item, Record):
            try:
                self.field_list.check(item.fields)
            except FieldCheckError as error:
                raise MappingError(raw.ref, self._describe_field_problems(error)) from None
        return item

    def _describe_field_problems(self, error: FieldCheckError) -> str:
        # An undeclared name can be text from the source, so those are only counted.
        declared = {spec.name for spec in self.field_list.specs}
        known = [f"{name}: {text}" for name, text in error.problems.items() if name in declared]
        unknown = len(error.problems) - len(known)
        return "; ".join([*known, *([f"{unknown} undeclared fields"] if unknown else [])])


def _describe_item_problem(error: ValidationError) -> str:
    known = {*Record.model_fields, *Document.model_fields}
    found = {detail["loc"][0] for detail in error.errors(include_input=False) if detail["loc"]}
    names = sorted(str(name) for name in found & known)
    return f"wrong or missing: {', '.join(names) or 'a value'}"


class Pack(ReadOnlyModel):
    """Everything one use case supplies.

    `connect` creates the connectors from settings. Only the worker calls it, so the API process
    never holds the login details of a source.
    """

    name: FieldName
    description: RequiredText
    sources: Annotated[tuple[PackSource, ...], Field(min_length=1)]
    checklists: tuple[Checklist, ...] = ()
    question_instructions: RequiredText
    tools: tuple[Tool, ...] = ()
    actions: tuple[ActionSpec, ...] = ()
    connect: Callable[[Mapping[str, str]], tuple[Connector, ...]]

    @model_validator(mode="after")
    def _parts_fit_together(self) -> Self:
        _reject_clashes((self,))
        declared = {source.source for source in self.sources}
        for what, parts in (("checklist", self.checklists), ("action", self.actions)):
            unknown = sorted({part.source for part in parts} - declared)
            if unknown:
                raise ValueError(f"{what} for a source the pack does not have: {unknown}")
        return self

    def connectors(self, settings: Mapping[str, str]) -> tuple[Connector, ...]:
        """Create the connectors, one per source instance, and check that they fit the pack.

        `settings` holds this pack's own settings only.
        """
        created = self._create_connectors(settings)
        declared = {source.source for source in self.sources}
        unknown = sorted({connector.source for connector in created} - declared)
        if unknown:
            raise ValueError(f"connector for a source the pack does not have: {unknown}")
        reject_repeated("connector", ((item.source, item.instance) for item in created))
        return created

    def _create_connectors(self, settings: Mapping[str, str]) -> tuple[Connector, ...]:
        try:
            return tuple(self.connect(settings))
        except KeyError as error:
            problem = f"missing setting {error}"
        except Exception as error:  # noqa: BLE001
            # The original message can hold a password, for example from int(settings["port"]).
            problem = describe_crash(error)
        # Raised out here, because an error raised above would carry the first one with its values.
        raise PackSettingsError(f"{self.name}: {problem}")


class PackRegistry(ReadOnlyModel):
    """The enabled packs. The entry points build it, and the engine looks parts up in it."""

    packs: Annotated[tuple[Pack, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _packs_do_not_clash(self) -> Self:
        reject_repeated("pack", (pack.name for pack in self.packs))
        _reject_clashes(self.packs)
        return self

    def source(self, name: str) -> PackSource:
        for pack in self.packs:
            for source in pack.sources:
                if source.source == name:
                    return source
        raise UnknownPartError(f"no enabled pack has the source {name!r}")

    def action(self, name: str) -> ActionSpec:
        for pack in self.packs:
            for action in pack.actions:
                if action.name == name:
                    return action
        raise UnknownPartError(f"no enabled pack has the action {name!r}")

    def checklist(self, record: Record) -> Checklist:
        for pack in self.packs:
            for checklist in pack.checklists:
                if (checklist.source, checklist.kind) == (record.ref.source, record.kind):
                    return checklist
        raise UnknownPartError(
            f"no enabled pack has a checklist for {record.kind!r} from {record.ref.source!r}"
        )


def _reject_clashes(packs: tuple[Pack, ...]) -> None:
    reject_repeated("source", (item.source for pack in packs for item in pack.sources))
    reject_repeated(
        "checklist", ((item.source, item.kind) for pack in packs for item in pack.checklists)
    )
    # The model sees tools and actions side by side, so they share one set of names.
    reject_repeated(
        "tool or action", (item.name for pack in packs for item in (*pack.tools, *pack.actions))
    )
