"""What a model gets to see of an investigation, and which sources it may name.

Other people wrote the texts in the records. They are sent as values of JSON, apart from the
instructions.
"""

import json
from collections.abc import Mapping
from datetime import datetime
from types import MappingProxyType

from knowledge_platform.agent.claims import MAX_SOURCES
from knowledge_platform.agent.instructions import MAX_STATEMENTS
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    Citation,
    Investigation,
    ReadOnlyModel,
    Record,
    RecordCount,
    RecordQuery,
    SearchOutcome,
    SourceRef,
)


class ModelInput(ReadOnlyModel):
    """`data` is the text for the model. A record has a short number in it, such as R1."""

    data: str
    citations: Mapping[str, Citation]
    checks: frozenset[str]

    @property
    def answer_schema(self) -> dict[str, object]:
        """JSON schema for the answer. Without a limit on the length of a text: a server would cut
        a sentence off there, and half a sentence can say the opposite."""
        sources = [*self.citations, *sorted(self.checks)]
        return _object(
            claims={
                "type": "array",
                "maxItems": MAX_STATEMENTS,
                "items": _object(
                    text={"type": "string"},
                    sources={
                        "type": "array",
                        "maxItems": MAX_SOURCES,
                        "items": {"type": "string", "enum": sources},
                    },
                ),
            }
        )


def describe_investigation(investigation: Investigation) -> ModelInput:
    """Only the checks that ran in full, and what they found. The verdict is left out."""
    finished = tuple(result for result in investigation.results if _is_finished(result))
    records = {investigation.record.ref: investigation.record} | {
        record.ref: record for result in finished for record in result.records
    }
    numbers = {ref: f"R{place}" for place, ref in enumerate(records, start=1)}
    content = {
        "investigated_record": numbers[investigation.record.ref],
        "records": {numbers[ref]: _describe_record(record) for ref, record in records.items()},
        "checks": [_describe_check(result, numbers) for result in finished],
    }
    return ModelInput(
        data=_as_plain_json({"untrusted_data": content}),
        citations=MappingProxyType({number: Citation(ref=ref) for ref, number in numbers.items()}),
        # Code writes each "nothing found" sentence, so such a check supports no statement.
        checks=frozenset(result.name for result in finished if result.status is CheckStatus.FOUND),
    )


def _is_finished(result: CheckResult) -> bool:
    return result.status is not CheckStatus.DID_NOT_APPLY and not result.incomplete


def _as_plain_json(content: object) -> str:
    """JSON in ASCII, without < and >. In a model they start and end marks such as the end of a
    message, which a username could hold."""
    text = json.dumps(content, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e")


def _describe_record(record: Record) -> dict[str, object]:
    return {
        "kind": record.kind,
        "title": record.title,
        "time": _write_time(record.occurred_at),
        "fields": dict(record.fields),
    }


def _describe_check(result: CheckResult, numbers: Mapping[SourceRef, str]) -> dict[str, object]:
    return {
        "name": result.name,
        "question": result.question,
        "result": result.status.value,
        "facts": result.facts,
        "searches": [_describe_search(search, numbers) for search in result.searches],
    }


def _describe_search(
    outcome: SearchOutcome, numbers: Mapping[SourceRef, str]
) -> dict[str, object]:
    search = outcome.search
    query = search.query if isinstance(search, RecordCount) else search
    asked = (
        {
            "filters": [item.model_dump(mode="json") for item in query.filters],
            "from": _write_time(query.occurred_from),
            "before": _write_time(query.occurred_before),
        }
        if isinstance(query, RecordQuery)
        else {}
    )
    found = [numbers[item.record.ref] for item in outcome.evidence]
    return asked | {"count": outcome.count, "records": found}


def _write_time(time: datetime | None) -> str | None:
    """The shorter of the two forms that the check of the claims accepts."""
    return None if time is None else time.isoformat().replace("+00:00", "Z")


def _object(**properties: object) -> dict[str, object]:
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }
