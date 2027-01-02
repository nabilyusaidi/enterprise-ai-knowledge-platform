"""Model calls, the tool loop, checklists and approvals."""

from knowledge_platform.agent.claims import (
    CheckedExplanation,
    Claim,
    Explanation,
    remove_unsupported_claims,
)
from knowledge_platform.agent.explanation import (
    AnswerSettings,
    ExplanationOrigin,
    ExplanationOutcome,
    explain,
)
from knowledge_platform.agent.investigate import TIME_LIMIT, investigate
from knowledge_platform.agent.model_client import ExplanationProblem, ModelClient
from knowledge_platform.agent.model_settings import (
    ModelSettings,
    ModelSettingsError,
    load_model_settings,
)

__all__ = [
    "TIME_LIMIT",
    "AnswerSettings",
    "CheckedExplanation",
    "Claim",
    "Explanation",
    "ExplanationOrigin",
    "ExplanationOutcome",
    "ExplanationProblem",
    "ModelClient",
    "ModelSettings",
    "ModelSettingsError",
    "explain",
    "investigate",
    "load_model_settings",
    "remove_unsupported_claims",
]
