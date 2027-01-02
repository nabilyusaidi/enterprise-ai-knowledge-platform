import logging
import secrets
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from threading import Event
from traceback import format_exception

import pytest
from api_clock import Clock
from attached_errors import text_of_error_and_attached
from pydantic import SecretStr

from knowledge_platform.api import sessions
from knowledge_platform.api.sessions import NoSessionError, SessionStore, TooManySessionsError
from knowledge_platform.api.settings import ApiSettings
from knowledge_platform.packs.wazuh import WazuhLogin

MINUTE = 60
HOUR = 60 * MINUTE


@dataclass(frozen=True)
class OpenLogin:
    """A login that shows its password, so that the store has to hide it by itself."""

    name: str
    password: str


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(clock: Clock) -> SessionStore[WazuhLogin]:
    return SessionStore(ApiSettings(), clock=clock)


def make_login(name: str = "analyst") -> WazuhLogin:
    return WazuhLogin(name=name, password=SecretStr(secrets.token_urlsafe(24)))


def test_a_session_gives_back_the_login_of_its_own_person(
    store: SessionStore[WazuhLogin],
) -> None:
    logins = [make_login("first"), make_login("second")]
    session_ids = [store.start(login) for login in logins]

    assert [store.find(session_id) for session_id in session_ids] == logins


def test_a_session_ends_after_30_minutes_without_use(
    store: SessionStore[WazuhLogin], clock: Clock
) -> None:
    login = make_login()
    session_id = store.start(login)

    clock.advance(30 * MINUTE - 1)
    assert store.find(session_id) == login
    # That use started a new 30 minutes.
    clock.advance(30 * MINUTE - 1)
    assert store.find(session_id) == login
    clock.advance(30 * MINUTE)
    with pytest.raises(NoSessionError):
        store.find(session_id)


def test_a_session_ends_after_8_hours_also_in_constant_use(
    store: SessionStore[WazuhLogin], clock: Clock
) -> None:
    login = make_login()
    session_id = store.start(login)

    for _ in range(8 * 60 - 1):
        clock.advance(MINUTE)
        assert store.find(session_id) == login
    clock.advance(MINUTE - 1)
    assert store.find(session_id) == login
    clock.advance(1)
    with pytest.raises(NoSessionError):
        store.find(session_id)


def test_a_refused_request_does_not_bring_a_session_back(
    store: SessionStore[WazuhLogin], clock: Clock
) -> None:
    session_id = store.start(make_login())
    clock.advance(30 * MINUTE)

    for _ in range(2):
        with pytest.raises(NoSessionError):
            store.find(session_id)


def test_signing_out_ends_only_that_session(store: SessionStore[WazuhLogin]) -> None:
    login = make_login()
    session_id, other_device = store.start(login), store.start(login)

    store.end(session_id)
    # Signing out twice, for example in two tabs, is no error.
    store.end(session_id)

    with pytest.raises(NoSessionError):
        store.find(session_id)
    assert store.find(other_device) == login


def test_a_fourth_session_of_one_person_ends_their_oldest(
    store: SessionStore[WazuhLogin], clock: Clock
) -> None:
    other = store.start(make_login("other"))
    oldest, second, third = (store.start(make_login()) for _ in range(3))
    clock.advance(MINUTE)
    # The oldest is the one that started first, also when it was used last.
    store.find(oldest)

    fourth = store.start(make_login())

    with pytest.raises(NoSessionError):
        store.find(oldest)
    for session_id in (other, second, third, fourth):
        store.find(session_id)


def test_names_that_differ_only_in_case_are_two_people(store: SessionStore[WazuhLogin]) -> None:
    """Wazuh can have both, so one of them must not end a session of the other."""
    first = store.start(make_login("analyst"))

    for _ in range(4):
        store.start(make_login("Analyst"))

    assert store.find(first).name == "analyst"


def test_a_full_store_still_lets_a_person_replace_their_oldest_session(clock: Clock) -> None:
    store = SessionStore[WazuhLogin](ApiSettings(session_limit=3), clock=clock)
    oldest, *_ = (store.start(make_login()) for _ in range(3))

    newest = store.start(make_login())

    assert store.find(newest)
    with pytest.raises(NoSessionError):
        store.find(oldest)


def test_a_request_that_is_no_use_does_not_keep_a_session_open(
    store: SessionStore[WazuhLogin], clock: Clock
) -> None:
    login = make_login()
    session_id = store.start(login)
    clock.advance(30 * MINUTE - 1)

    assert store.find(session_id, counts_as_use=False) == login
    clock.advance(1)

    with pytest.raises(NoSessionError):
        store.find(session_id)


@pytest.mark.parametrize("unknown", ["", "unknown", "a" * 43])
def test_an_unknown_session_is_refused(store: SessionStore[WazuhLogin], unknown: str) -> None:
    store.start(make_login())

    with pytest.raises(NoSessionError) as caught:
        store.find(SecretStr(unknown))

    if unknown:
        assert unknown not in text_of_error_and_attached(caught.value)


def test_a_restart_signs_everyone_out(clock: Clock) -> None:
    session_id = SessionStore[WazuhLogin](ApiSettings(), clock=clock).start(make_login())

    with pytest.raises(NoSessionError):
        SessionStore[WazuhLogin](ApiSettings(), clock=clock).find(session_id)


def test_a_full_store_refuses_a_new_session_and_keeps_the_others(clock: Clock) -> None:
    store = SessionStore[WazuhLogin](ApiSettings(session_limit=2), clock=clock)
    logins = [make_login("first"), make_login("second")]
    session_ids = [store.start(login) for login in logins]
    refused = make_login("third")

    with pytest.raises(TooManySessionsError) as caught:
        store.start(refused)

    assert refused.password.get_secret_value() not in text_of_error_and_attached(caught.value)
    assert [store.find(session_id) for session_id in session_ids] == logins


@pytest.mark.parametrize("way", ["signed out", "not used"])
def test_an_ended_session_makes_room_for_a_new_one(clock: Clock, way: str) -> None:
    store = SessionStore[WazuhLogin](ApiSettings(session_limit=1), clock=clock)
    session_id = store.start(make_login())
    if way == "signed out":
        store.end(session_id)
    else:
        clock.advance(30 * MINUTE)

    login = make_login("next")

    assert store.find(store.start(login)) == login


def test_sign_ins_at_the_same_moment_stay_within_the_limit(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SessionStore[WazuhLogin](ApiSettings(session_limit=3), clock=clock)
    make_token = secrets.token_urlsafe

    def make_token_slowly(size: int) -> str:
        # Gives the other threads time to pass the check of the limit, if they can.
        time.sleep(0.02)
        return make_token(size)

    logins = [make_login(str(number)) for number in range(12)]
    monkeypatch.setattr(secrets, "token_urlsafe", make_token_slowly)

    def is_started(login: WazuhLogin) -> bool:
        try:
            store.start(login)
        except TooManySessionsError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=len(logins)) as pool:
        assert sum(pool.map(is_started, logins)) == 3


def test_signing_out_during_a_request_is_final(
    store: SessionStore[WazuhLogin], monkeypatch: pytest.MonkeyPatch
) -> None:
    session_id = store.start(make_login())
    is_in_use = Event()

    def replace_slowly(session: object, **changes: object) -> object:
        # Gives the sign-out time to come in between, if it can.
        is_in_use.set()
        time.sleep(0.05)
        return replace(session, **changes)

    monkeypatch.setattr(sessions, "replace", replace_slowly)
    with ThreadPoolExecutor(max_workers=1) as pool:
        request = pool.submit(store.find, session_id)
        assert is_in_use.wait(timeout=5)
        store.end(session_id)
        request.result(timeout=5)

    with pytest.raises(NoSessionError):
        store.find(session_id)


@pytest.mark.parametrize(
    "touch",
    [
        lambda store: store.remove_ended(),
        lambda store: store.start(OpenLogin("next", "x")),
        lambda store: store.end(SecretStr("unknown")),
    ],
)
def test_the_login_of_an_ended_session_is_dropped(
    clock: Clock, touch: Callable[[SessionStore[OpenLogin]], object]
) -> None:
    store = SessionStore[OpenLogin](ApiSettings(), clock=clock)
    login = OpenLogin("analyst", secrets.token_urlsafe(24))
    store.start(login)
    clock.advance(30 * MINUTE)

    touch(store)

    assert not any(session.login is login for session in store._sessions.values())


def test_session_ids_are_long_and_never_repeat(clock: Clock) -> None:
    store = SessionStore[OpenLogin](ApiSettings(session_limit=1000), clock=clock)

    session_ids = {
        store.start(OpenLogin(str(number), "x")).get_secret_value() for number in range(1000)
    }

    assert len(session_ids) == 1000
    # 43 characters of 6 bits hold 32 random bytes.
    assert {len(session_id) for session_id in session_ids} == {43}


def test_no_log_error_or_text_form_shows_the_id_or_the_password(
    clock: Clock, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    store = SessionStore[OpenLogin](ApiSettings(session_limit=1), clock=clock)
    login = OpenLogin("analyst", secrets.token_urlsafe(24))
    session_id = store.start(login)
    store.find(session_id)
    # What a careless log line or a tool that saves the values of an object would write.
    logging.getLogger("careless").info("%s %r %r %s", store, store, vars(store), session_id)

    with pytest.raises(TooManySessionsError) as full:
        store.start(OpenLogin("other", login.password))
    store.end(session_id)
    with pytest.raises(NoSessionError) as ended:
        store.find(session_id)

    shown = caplog.text + "".join(
        text_of_error_and_attached(caught.value) + "".join(format_exception(caught.value))
        for caught in (full, ended)
    )
    assert "careless" in shown
    assert login.password not in shown
    assert session_id.get_secret_value() not in shown


def test_the_real_clock_also_counts_the_time_that_the_machine_sleeps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seconds = {time.CLOCK_BOOTTIME: 1_000.0}
    monkeypatch.setattr(time, "clock_gettime", seconds.__getitem__)
    store = SessionStore[WazuhLogin](ApiSettings())
    session_id = store.start(make_login())

    seconds[time.CLOCK_BOOTTIME] += 30 * MINUTE

    with pytest.raises(NoSessionError):
        store.find(session_id)
