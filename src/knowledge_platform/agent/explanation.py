"""Gives a checked explanation of an investigation, or the reason why there is none."""

import asyncio
import logging
from contextlib import suppress
from typing import Annotated

from pydantic import FailFast, Field, ValidationError

from knowledge_platform.agent.claims import (
    MAX_CHECK_NAME,
    MAX_CLAIM_TEXT,
    MAX_CLAIMS,
    MAX_SOURCES,
    CheckedExplanation,
    Claim,
    Explanation,
    has_hidden_character,
    remove_unsupported_claims,
)
from knowledge_platform.agent.instructions import INSTRUCTIONS, INSTRUCTIONS_VERSION
from knowledge_platform.agent.model_client import (
    TEMPERATURE,
    THINKING,
    ExplanationProblem,
    ModelClient,
    ModelError,
    too_slow_reason,
)
from knowledge_platform.agent.model_input import ModelInput, describe_investigation
from knowledge_platform.agent.model_settings import ModelSettings
from knowledge_platform.agent.wording import Wording
from knowledge_platform.core import Investigation, ReadOnlyModel, RequiredText, describe_crash

logger = logging.getLogger(__name__)


class AnswerSettings(ReadOnlyModel):
    """What the model was asked with. Another value can give another answer."""

    temperature: float
    thinking: bool
    max_input_characters: int
    max_answer_tokens: int
    max_answer_bytes: int
    max_calls: int
    time_limit_seconds: float


class ExplanationOrigin(ReadOnlyModel):
    """Which model was asked, and how. `version` is the one in our settings: the server uses the
    same name, but cannot prove which files it loaded."""

    model: str
    version: str
    settings: AnswerSettings
    instructions_version: str


class ExplanationOutcome(ReadOnlyModel):
    """The statements that may be shown, or a `problem` with its `reason` in words.

    `removed` counts the statements that code took out. `origin` is None when no model is set up.
    """

    claims: tuple[Claim, ...] = ()
    removed: Annotated[int, Field(ge=0)] = 0
    problem: ExplanationProblem | None = None
    reason: RequiredText | None = None
    origin: ExplanationOrigin | None = None


class _Statement(ReadOnlyModel):
    text: Annotated[RequiredText, Field(max_length=MAX_CLAIM_TEXT)]
    sources: Annotated[
        tuple[Annotated[str, Field(max_length=MAX_CHECK_NAME)], ...],
        Field(max_length=MAX_SOURCES),
        FailFast(),
    ]


class _Answer(ReadOnlyModel):
    claims: Annotated[tuple[_Statement, ...], Field(max_length=MAX_CLAIMS), FailFast()]


async def explain(investigation: Investigation, client: ModelClient | None) -> ExplanationOutcome:
    """Ask the model to explain the finished checks, and keep only what the evidence supports.

    It never raises for a model that is missing, silent, slow or wrong, so that the checks and the
    verdict can always be shown. The investigation is not changed.
    """
    if client is None:
        return ExplanationOutcome(
            problem=ExplanationProblem.NO_MODEL, reason="No model is set up, so none was used"
        )
    origin = _origin_of(client.settings)
    alert = investigation.record.ref
    try:
        # The client's own limit counts for each read, so a slow answer could take for ever.
        async with asyncio.timeout(client.settings.time_limit_seconds):
            checked = await _ask(investigation, client)
    except TimeoutError:
        problem, reason = ExplanationProblem.TOO_SLOW, too_slow_reason(client.settings)
    except ModelError as error:
        problem, reason = error.problem, str(error)
    except Exception as error:  # noqa: BLE001
        # Record content decides what our code meets, and the report must still be shown.
        problem, reason = ExplanationProblem.NO_ANSWER, f"Asking failed: {describe_crash(error)}"
    else:
        if checked.claims:
            return ExplanationOutcome(
                claims=checked.claims, removed=checked.removed, origin=origin
            )
        logger.warning(
            "No statement left source=%.200r instance=%.200r alert=%.200r removed=%s",
            alert.source,
            alert.instance,
            alert.source_id,
            checked.removed,
        )
        return ExplanationOutcome(
            removed=checked.removed,
            problem=ExplanationProblem.INVALID_ANSWER,
            reason="Every statement was removed, because its sources do not support it"
            if checked.removed
            else "The model wrote no statement",
            origin=origin,
        )
    logger.warning(
        "No explanation source=%.200r instance=%.200r alert=%.200r problem=%s reason=%s",
        alert.source,
        alert.instance,
        alert.source_id,
        problem,
        reason,
    )
    return ExplanationOutcome(problem=problem, reason=reason, origin=origin)


async def _ask(investigation: Investigation, client: ModelClient) -> CheckedExplanation:
    # In threads, so that a large investigation does not hold up other work.
    given = await asyncio.to_thread(describe_investigation, investigation)
    content = await client.ask(INSTRUCTIONS, given.data, given.answer_schema)
    return await asyncio.to_thread(_check, content, given, investigation)


def _check(content: str, given: ModelInput, investigation: Investigation) -> CheckedExplanation:
    answer = None
    # The error below is raised outside this block, so that it does not carry the model's text.
    with suppress(ValidationError):
        answer = _Answer.model_validate_json(content)
    if answer is None:
        raise ModelError(
            ExplanationProblem.INVALID_ANSWER, "The model wrote something of another form"
        )
    citations, checks = given.citations, given.checks
    known = citations.keys() | checks
    wording = Wording(investigation)
    claims = tuple(
        Claim(
            text=item.text,
            citations=tuple(citations[name] for name in names if name in citations),
            checks=tuple(name for name in names if name in checks),
        )
        for item in answer.claims
        for names in (dict.fromkeys(item.sources),)
        if names and known.issuperset(names) and not has_hidden_character(item.text)
    )
    # A whole fact needs no look at its values: code wrote it.
    repeated = {claim for claim in claims if wording.repeats_a_fact(claim)}
    shortened = {
        claim: wording.without_commands_and_paths(claim)
        for claim in claims
        if claim not in repeated and wording.allows(claim)
    }
    supported = remove_unsupported_claims(
        Explanation(claims=tuple(shortened.values())), investigation
    ).claims
    kept = tuple(
        claim for claim in claims if claim in repeated or shortened.get(claim) in supported
    )
    return CheckedExplanation(claims=kept, removed=len(answer.claims) - len(kept))


def _origin_of(settings: ModelSettings) -> ExplanationOrigin:
    return ExplanationOrigin(
        model=settings.name,
        version=settings.version,
        settings=AnswerSettings(
            temperature=TEMPERATURE,
            thinking=THINKING,
            max_input_characters=settings.max_input_characters,
            max_answer_tokens=settings.max_answer_tokens,
            max_answer_bytes=settings.max_answer_bytes,
            max_calls=settings.max_calls,
            time_limit_seconds=settings.time_limit_seconds,
        ),
        instructions_version=INSTRUCTIONS_VERSION,
    )
