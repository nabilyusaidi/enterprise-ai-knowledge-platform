"""What a model gets to see of an investigation, and which sentences it may choose.

Other people wrote the texts in the records. They are sent as values of JSON, apart from the
instructions.
"""

import json
from collections.abc import Mapping
from datetime import datetime
from types import MappingProxyType

from knowledge_platform.agent.claims import Claim
from knowledge_platform.agent.instructions import MAX_CHOSEN
from knowledge_platform.agent.sentences import ran_in_full, write_time
from knowledge_platform.core import (
    CheckResult,
    Investigation,
    ReadOnlyModel,
    Record,
    RecordCount,
    RecordQuery,
    SearchOutcome,
    SourceRef,
)


class ModelInput(ReadOnlyModel):
    """`data` is the text for the model. `sentences` has each offered one under its number."""

    data: str
    sentences: Mapping[str, Claim]

    @property
    def answer_schema(self) -> dict[str, object]:
        """JSON schema for the answer: only the numbers that were offered."""
        return {
            "type": "object",
            "properties": {
                "sentences": {
                    "type": "array",
                    "maxItems": MAX_CHOSEN,
                    "items": {"type": "string", "enum": list(self.sentences)},
                }
            },
            "required": ["sentences"],
            "additionalProperties": False,
        }


def describe_investigation(investigation: Investigation, offered: tuple[Claim, ...]) -> ModelInput:
    """Only the checks that ran in full, what they found, and the sentences about them. The verdict
    is left out."""
    sentences = {f"S{place}": claim for place, claim in enumerate(offered, start=1)}
    finished = tuple(result for result in investigation.results if ran_in_full(result))
    records = {investigation.record.ref: investigation.record} | {
        record.ref: record for result in finished for record in result.records
    }
    numbers = {ref: f"R{place}" for place, ref in enumerate(records, start=1)}
    content = {
        "investigated_record": numbers[investigation.record.ref],
        "records": {numbers[ref]: _describe_record(record) for ref, record in records.items()},
        "checks": [_describe_check(result, numbers) for result in finished],
        "sentences": {number: claim.text for number, claim in sentences.items()},
    }
    return ModelInput(
        data=_as_plain_json({"untrusted_data": content}), sentences=MappingProxyType(sentences)
    )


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
    return None if time is None else write_time(time)
