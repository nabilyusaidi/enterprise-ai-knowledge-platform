"""Asks the model server of the settings to choose sentences about one invented sign-in:
python -m knowledge_platform.agent.try_model
"""

import asyncio
import logging
import os
import sys
from datetime import UTC, datetime

from knowledge_platform.agent.explanation import ExplanationOutcome, explain
from knowledge_platform.agent.model_client import ModelClient
from knowledge_platform.agent.model_settings import (
    VARIABLES,
    ModelSettings,
    ModelSettingsError,
    load_model_settings,
)
from knowledge_platform.core import (
    CheckResult,
    CheckStatus,
    DataAge,
    Investigation,
    Record,
    SourceRef,
)

logger = logging.getLogger(__name__)

_TIME = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)
# Invented, so no real alert leaves the platform.
_EXAMPLE = Investigation(
    record=Record(
        ref=SourceRef(source="example", instance="example", source_id="1"),
        kind="sign-in",
        title="Sign-in failed",
        occurred_at=_TIME,
        access_label="example",
        fields={"machine": "mail-01", "account": "tomas", "source_ip": "192.0.2.10"},
    ),
    data_age=DataAge(checked_at=_TIME, newest_visible=_TIME, newest_in_place=_TIME),
    results=(
        CheckResult(
            name="target",
            question="Which account was tried?",
            status=CheckStatus.FOUND,
            facts=(
                "mail-01 is in the asset list",
                "Account 'tomas' is an administrator of mail-01",
            ),
        ),
        CheckResult(
            name="later",
            question="Did the address sign in later?",
            status=CheckStatus.FAILED,
            problem="Invented, to show the sentence that code adds",
        ),
    ),
    verdict="example",
)


async def _try(settings: ModelSettings) -> ExplanationOutcome:
    async with ModelClient(settings) as client:
        return await explain(_EXAMPLE, client)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        settings = load_model_settings(os.environ)
        if settings is None:
            logger.error("No model is set up: %s is missing.", VARIABLES["url"])
            return 1
        outcome = asyncio.run(_try(settings))
    except ModelSettingsError as error:
        logger.error("%s", error)  # noqa: TRY400 - the message says all, a traceback adds nothing
        return 1
    if outcome.problem is not None:
        logger.error("No explanation: %s.", outcome.reason)
        return 1
    for claim in outcome.claims:
        sys.stdout.write(f"Chosen by the model: {claim.text}\n")
    for claim in outcome.added:
        sys.stdout.write(f"Added by code: {claim.text}\n")
    logger.info("The connection works. Numbers that were left out: %s.", outcome.removed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
