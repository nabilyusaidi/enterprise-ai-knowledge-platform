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
    that were left out. `origin` is None when no model is set up.
    """

    claims: tuple[Claim, ...] = ()
    added: tuple[Claim, ...] = ()
    removed: Annotated[int, Field(ge=0)] = 0
    problem: ExplanationProblem | None = None
    reason: RequiredText | None = None
    origin: ExplanationOrigin | None = None


class _Answer(ReadOnlyModel):
    sentences: Annotated[tuple[str, ...], Field(max_length=_MOST_NUMBERS), FailFast()]


class _Choice(ReadOnlyModel):
    claims: tuple[Claim, ...]
    removed: int


async def explain(investigation: Investigation, client: ModelClient | None) -> ExplanationOutcome:
    """Write sentences about the checks, and ask the model which ones are the most important.

    It never raises for a model that is missing, silent, slow or wrong, so that the checks and the
    verdict can always be shown. The investigation is not changed.
    """
    origin = None if client is None else _origin_of(client.settings)
    try:
        # In a thread, so that a large investigation does not hold up other work.
        sentences = await asyncio.to_thread(write_sentences, investigation)
    except Exception as error:  # noqa: BLE001
        # Record content decides what our code meets, and the report must still be shown.
        reason = f"The sentences could not be written: {describe_crash(error)}"
        return _without_choice(investigation, (), ExplanationProblem.NO_ANSWER, reason, origin)
    added = sentences.added
    if client is None:
        return ExplanationOutcome(
            added=added,
            problem=ExplanationProblem.NO_MODEL,
            reason="No model is set up, so none was used",
        )
    try:
        # The client's own limit counts for each read, so a slow answer could take for ever.
        async with asyncio.timeout(client.settings.time_limit_seconds):
            choice = await _ask(investigation, sentences.offered, client)
    except TimeoutError:
        problem, reason = ExplanationProblem.TOO_SLOW, too_slow_reason(client.settings)
    except ModelError as error:
        problem, reason = error.problem, str(error)
    except Exception as error:  # noqa: BLE001
        problem, reason = ExplanationProblem.NO_ANSWER, f"Asking failed: {describe_crash(error)}"
    else:
        if choice.claims:
            return ExplanationOutcome(
                claims=choice.claims, added=added, removed=choice.removed, origin=origin
            )
        problem = ExplanationProblem.INVALID_ANSWER
        reason = (
            "Every number was left out, because no sentence has it"
            if choice.removed
            else "The model chose no sentence"
        )
        return _without_choice(investigation, added, problem, reason, origin, choice.removed)
    return _without_choice(investigation, added, problem, reason, origin)


def _without_choice(
    investigation: Investigation,
    added: tuple[Claim, ...],
    problem: ExplanationProblem,
    reason: str,
    origin: ExplanationOrigin | None,
    removed: int = 0,
) -> ExplanationOutcome:
    alert = investigation.record.ref
    logger.warning(
        "No explanation source=%.200r instance=%.200r alert=%.200r problem=%s reason=%s",
        alert.source,
        alert.instance,
        alert.source_id,
        problem,
        reason,
    )
    return ExplanationOutcome(
        added=added, removed=removed, problem=problem, reason=reason, origin=origin
    )


async def _ask(
    investigation: Investigation, offered: tuple[Claim, ...], client: ModelClient
) -> _Choice:
    if not offered:
        raise ModelError(
            ExplanationProblem.NO_ANSWER,
            "The model was not asked, because there is nothing to choose from",
        )
    given = await asyncio.to_thread(describe_investigation, investigation, offered)
    return _choose(await client.ask(INSTRUCTIONS, given.data, given.answer_schema), given)


def _choose(content: str, given: ModelInput) -> _Choice:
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
    return _Choice(
        claims=tuple(given.sentences[number] for number in chosen),
        removed=len(answer.sentences) - len(chosen),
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
