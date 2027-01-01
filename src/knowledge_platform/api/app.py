"""FastAPI application factory."""

import os

from fastapi import FastAPI

from knowledge_platform.api.security_headers import SecurityHeaders
from knowledge_platform.api.settings import load_api_settings


def create_app() -> SecurityHeaders:
    """Build the API from the environment. Raises ApiSettingsError when a setting is wrong."""
    settings = load_api_settings(os.environ)
    app = FastAPI(
        title="Enterprise AI Knowledge Platform",
        # Without the list of routes, FastAPI leaves out /docs and /redoc as well.
        openapi_url="/openapi.json" if settings.docs == "on" else None,
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return SecurityHeaders(app)
