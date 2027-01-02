"""Gives the most important sentences about an investigation. Code writes them, a model chooses."""

import asyncio
import logging
from contextlib import suppress
from typing import Annotated

from pydantic import FailFast, Field, ValidationError

from knowledge_platform.agent.claims import Claim
from knowledge_platform.agent.instructions import (
    INSTRUCTIONS,
    INSTRUCTIONS_VERSION,
    MAX_CHOSEN,
)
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
from knowledge_platform.agent.sentences import write_sentences
from knowledge_platform.core import Investigation, ReadOnlyModel, RequiredText, describe_crash

logger = logging.getLogger(__name__)

# Far more than asked for. An answer with more numbers than this is not read.
_MOST_NUMBERS = 50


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
    """The sentences that the model chose, or a `problem` with its `reason` in words.

    Code wrote all sentences. `claims` is a selection, the most important first, and not a verdict.
    `added` is about the checks that failed or are incomplete. Code adds these, also when there is
    a problem, unless our own code could not write the sentences. `removed` counts the numbers
    that were left out. `offered` is how many sentences there were to choose from. `origin` is None
    when no model was asked.
    """

    claims: tuple[Claim, ...] = ()
    added: tuple[Claim, ...] = ()
    offered: Annotated[int, Field(ge=0)] = 0
    removed: Annotated[int, Field(ge=0)] = 0
    problem: ExplanationProblem | None = None
    reason: RequiredText | None = None
    origin: ExplanationOrigin | None = None


class _Answer(ReadOnlyModel):
    sentences: Annotated[tuple[str, ...], Field(max_length=_MOST_NUMBERS), FailFast()]


class _Choice(ReadOnlyModel):
    """What asking the model adds to an outcome."""

    claims: tuple[Claim, ...] = ()
    removed: int = 0
    problem: ExplanationProblem | None = None
    reason: str | None = None
    origin: ExplanationOrigin | None = None


async def explain(investigation: Investigation, client: ModelClient | None) -> ExplanationOutcome:
    """Write sentences about the checks, and ask the model which ones are the most important.

    It never raises for a model that is missing, silent, slow or wrong, so that the checks and the
    verdict can always be shown. The investigation is not changed.
    """
    try:
        # In a thread, so that a large investigation does not hold up other work.
        sentences = await asyncio.to_thread(write_sentences, investigation)
    except Exception as error:  # noqa: BLE001
        # Record content decides what our code meets, and the report must still be shown.
        reason = f"The sentences could not be written: {describe_crash(error)}"
        outcome = ExplanationOutcome(problem=ExplanationProblem.NO_ANSWER, reason=reason)
    else:
        written = ExplanationOutcome(added=sentences.added, offered=len(sentences.offered))
        if client is None:
            return written.model_copy(
                update={
                    "problem": ExplanationProblem.NO_MODEL,
                    "reason": "No model is set up, so none was used",
                }
            )
        choice = await _ask(investigation, sentences.offered, client)
        outcome = written.model_copy(update=dict(choice))
    if outcome.problem is not None:
        alert = investigation.record.ref
        logger.warning(
            "No explanation source=%.200r instance=%.200r alert=%.200r problem=%s reason=%s",
            alert.source,
            alert.instance,
            alert.source_id,
            outcome.problem,
            outcome.reason,
        )
    return outcome


async def _ask(
    investigation: Investigation, offered: tuple[Claim, ...], client: ModelClient
) -> _Choice:
    origin = None
    try:
        if not offered:
            raise ModelError(
                ExplanationProblem.NO_ANSWER,
                "The model was not asked, because there is nothing to choose from",
            )
        given = await asyncio.to_thread(describe_investigation, investigation, offered)
        client.refuse_too_long(INSTRUCTIONS, given.data)
        origin = _origin_of(client.settings)
        # The client's own limit counts for each read, so a slow answer could take for ever.
        async with asyncio.timeout(client.settings.time_limit_seconds):
            content = await client.ask(INSTRUCTIONS, given.data, given.answer_schema)
        return _choose(content, given, origin)
    except TimeoutError:
        problem, reason = ExplanationProblem.TOO_SLOW, too_slow_reason(client.settings)
    except ModelError as error:
        problem, reason = error.problem, str(error)
    except Exception as error:  # noqa: BLE001
        problem, reason = ExplanationProblem.NO_ANSWER, f"Asking failed: {describe_crash(error)}"
    return _Choice(problem=problem, reason=reason, origin=origin)


def _choose(content: str, given: ModelInput, origin: ExplanationOrigin) -> _Choice:
    answer = None
    # The error below is raised outside this block, so that it does not carry the model's text.
    with suppress(ValidationError):
        answer = _Answer.model_validate_json(content)
    if answer is None:
        raise ModelError(
            ExplanationProblem.INVALID_ANSWER, "The model wrote something of another form"
        )
    known = [number for number in dict.fromkeys(answer.sentences) if number in given.sentences]
    chosen = known[:MAX_CHOSEN]
    removed = len(answer.sentences) - len(chosen)
    if chosen:
        claims = tuple(given.sentences[number] for number in chosen)
        return _Choice(claims=claims, removed=removed, origin=origin)
    return _Choice(
        removed=removed,
        problem=ExplanationProblem.INVALID_ANSWER,
        reason="Every number was left out, because no sentence has it"
        if removed
        else "The model chose no sentence",
        origin=origin,
    )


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
