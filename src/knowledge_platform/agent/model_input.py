"""What a model gets to see of an investigation, and which sentences it may choose.

Other people wrote the texts in the records. They are sent as values of JSON, apart from the
instructions.
"""

import json
from collections.abc import Mapping

from knowledge_platform.agent.claims import Claim
from knowledge_platform.agent.instructions import MAX_CHOSEN
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    Investigation,
    ReadOnlyModel,
    Record,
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
    """The sentences, and what the checks that ran in full found. The verdict is left out.

    What a check found is said once: a check holds the numbers of its sentences.
    """
    sentences = {f"S{place}": claim for place, claim in enumerate(offered, start=1)}
    by_check: dict[str, list[str]] = {}
    for number, claim in sentences.items():
        for name in claim.checks:
            by_check.setdefault(name, []).append(number)
    finished = tuple(result for result in investigation.results if _ran_in_full(result))
    records = {investigation.record.ref: investigation.record} | {
        record.ref: record for result in finished for record in result.records
    }
    numbers = {ref: f"R{place}" for place, ref in enumerate(records, start=1)}
    content = {
        "investigated_record": numbers[investigation.record.ref],
        "records": {numbers[ref]: _describe_record(record) for ref, record in records.items()},
        "checks": [
            {
                "question": result.question,
                "sentences": by_check.get(result.name, []),
                "records": list(dict.fromkeys(numbers[record.ref] for record in result.records)),
            }
            for result in finished
        ],
        "sentences": {number: claim.text for number, claim in sentences.items()},
    }
    return ModelInput(data=_as_plain_json({"untrusted_data": content}), sentences=sentences)


def _ran_in_full(result: CheckResult) -> bool:
    return (
        result.status is not CheckStatus.DID_NOT_APPLY
        and not result.incomplete
        and result.problem is None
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
        "time": record.occurred_at and record.occurred_at.isoformat(),
        "fields": dict(record.fields),
    }
