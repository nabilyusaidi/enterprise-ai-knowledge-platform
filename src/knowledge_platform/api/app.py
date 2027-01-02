"""FastAPI application factory."""

import asyncio
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI

from knowledge_platform.api.access_log import leave_out_queries
from knowledge_platform.api.client_address import TrustNamedProxies
from knowledge_platform.api.clock import seconds_since_start_of_machine
from knowledge_platform.api.error_answers import (
    login_not_checked,
    login_refused,
    sign_in_busy,
    too_many_attempts,
    too_many_sessions,
)
from knowledge_platform.api.invalid_requests import hide_invalid_input
from knowledge_platform.api.person_wazuh import LoginNotCheckedError, WazuhConnection
from knowledge_platform.api.repeat import repeat
from knowledge_platform.api.request_checks import RefuseOtherWebsites, RequireSession
from knowledge_platform.api.security_headers import SecurityHeaders
from knowledge_platform.api.sessions import SessionStore, TooManySessionsError
from knowledge_platform.api.settings import load_api_settings
from knowledge_platform.api.sign_in import router as sign_in_router
from knowledge_platform.api.sign_in_limits import (
    SignInBusyError,
    SignInLimits,
    TooManyAttemptsError,
)
from knowledge_platform.packs.wazuh import LoginRefusedError, WazuhLogin, load_indexer_settings

_CLEAN_UP_SECONDS = 60


def create_app(*, clock: Callable[[], float] = seconds_since_start_of_machine) -> SecurityHeaders:
    """Build the API from the environment.

    Raises ApiSettingsError or IndexerSettingsError when a setting is wrong.
    """
    leave_out_queries()
    settings = load_api_settings(os.environ)
    app = FastAPI(
        title="Enterprise AI Knowledge Platform",
        # Without the list of routes, FastAPI leaves out /docs and /redoc as well.
        openapi_url="/openapi.json" if settings.docs == "on" else None,
        lifespan=_clean_up_while_running,
    )
    hide_invalid_input(app)
    app.add_exception_handler(LoginRefusedError, login_refused)
    app.add_exception_handler(LoginNotCheckedError, login_not_checked)
    app.add_exception_handler(TooManyAttemptsError, too_many_attempts)
    app.add_exception_handler(SignInBusyError, sign_in_busy)
    app.add_exception_handler(TooManySessionsError, too_many_sessions)
    app.state.sessions = SessionStore[WazuhLogin](settings, clock=clock)
    app.state.sign_in_limits = SignInLimits(clock=clock)
    app.state.wazuh = WazuhConnection(load_indexer_settings(os.environ))
    app.include_router(sign_in_router)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Around the app and not in it, so that no route, router or mounted app is outside the checks.
    checked = RefuseOtherWebsites(RequireSession(app, app.state.sessions))
    return SecurityHeaders(TrustNamedProxies(checked, settings.trusted_proxies))


@asynccontextmanager
async def _clean_up_while_running(app: FastAPI) -> AsyncIterator[None]:
    """Forgets the logins of ended sessions also while nobody uses the API."""
    clean_up = repeat(
        app.state.sessions.remove_ended, _CLEAN_UP_SECONDS, name="the clean-up of ended sessions"
    )
    timer = asyncio.create_task(clean_up)
    try:
        yield
    finally:
        timer.cancel()
        with suppress(asyncio.CancelledError):
            await timer
