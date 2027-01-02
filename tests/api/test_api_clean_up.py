"""The timer that forgets the logins of ended sessions."""

import asyncio
import logging
import secrets
import time

import pytest
from api_clock import Clock
from app_routes import fastapi_of, start_session
from fastapi.testclient import TestClient

from knowledge_platform.api import app as app_module
from knowledge_platform.api.app import create_app
from knowledge_platform.api.repeat import repeat

LIMIT_SECONDS = 5


def test_the_login_of_an_ended_session_is_forgotten_while_nobody_uses_the_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_module, "_CLEAN_UP_SECONDS", 0.01)
    clock = Clock()
    app = create_app(clock=clock)
    sessions = fastapi_of(app).state.sessions

    with TestClient(app):
        start_session(app)
        time.sleep(0.05)
        assert len(sessions._sessions) == 1
        clock.advance(30 * 60)
        deadline = time.monotonic() + LIMIT_SECONDS
        while sessions._sessions:
            assert time.monotonic() < deadline
            time.sleep(0.01)


def test_the_timer_ends_with_the_app(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(app_module, "_CLEAN_UP_SECONDS", 0.01)
    app = create_app()
    calls: list[None] = []
    monkeypatch.setattr(fastapi_of(app).state.sessions, "remove_ended", lambda: calls.append(None))

    with TestClient(app):
        time.sleep(0.05)
    after_the_end = len(calls)
    time.sleep(0.05)

    assert after_the_end > 0
    assert len(calls) == after_the_end
    assert caplog.records == []


@pytest.mark.anyio
async def test_the_timer_goes_on_after_an_error_and_logs_it_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    secret = secrets.token_urlsafe(24)
    faults = [RuntimeError(secret)] * 3 + [KeyError(secret), None, None]
    done = asyncio.Event()

    def work() -> None:
        if not faults:
            done.set()
            return
        if fault := faults.pop(0):
            raise fault

    timer = asyncio.create_task(repeat(work, 0.001, name="the clean-up"))
    async with asyncio.timeout(LIMIT_SECONDS):
        await done.wait()
    timer.cancel()
    await asyncio.gather(timer, return_exceptions=True)

    assert timer.cancelled()
    assert caplog.messages == [
        "the clean-up failed and is tried again: RuntimeError",
        "the clean-up failed and is tried again: KeyError",
        "the clean-up works again after 4 failure(s)",
    ]
    assert secret not in caplog.text
