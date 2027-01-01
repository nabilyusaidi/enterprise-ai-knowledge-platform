"""FastAPI application factory."""

import os

from fastapi import FastAPI

from knowledge_platform.api.access_log import leave_out_queries
from knowledge_platform.api.invalid_requests import hide_invalid_input
from knowledge_platform.api.request_checks import RefuseOtherWebsites, RequireSession
from knowledge_platform.api.security_headers import SecurityHeaders
from knowledge_platform.api.sessions import SessionStore
from knowledge_platform.api.settings import load_api_settings
from knowledge_platform.packs.wazuh import WazuhLogin


def create_app() -> SecurityHeaders:
    """Build the API from the environment. Raises ApiSettingsError when a setting is wrong."""
    leave_out_queries()
    settings = load_api_settings(os.environ)
    app = FastAPI(
        title="Enterprise AI Knowledge Platform",
        # Without the list of routes, FastAPI leaves out /docs and /redoc as well.
        openapi_url="/openapi.json" if settings.docs == "on" else None,
    )
    hide_invalid_input(app)
    app.state.sessions = SessionStore[WazuhLogin](settings)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Around the app and not in it, so that no route, router or mounted app is outside the checks.
    return SecurityHeaders(RefuseOtherWebsites(RequireSession(app, app.state.sessions)))
