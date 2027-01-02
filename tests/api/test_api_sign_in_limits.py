"""The limits on wrong passwords, first alone and then through the whole app."""

import asyncio
import secrets
from collections.abc import Awaitable, Callable
from contextlib import suppress

import httpx2
import pytest
from api_clock import Clock
from fake_wazuh import FakeWazuh, connect
from starlette.types import ASGIApp

from knowledge_platform.api import sign_in_limits
from knowledge_platform.api.app import create_app
from knowledge_platform.api.sign_in_limits import (
    SignInBusyError,
    SignInLimits,
    TooManyAttemptsError,
)

MINUTE = 60
HERE, ELSEWHERE = "192.0.2.1", "192.0.2.2"


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def limits(clock: Clock) -> SignInLimits:
    return SignInLimits(clock=clock)


def guess(limits: SignInLimits, address: str, name: str, *, is_wrong: bool = True) -> None:
    attempt = limits.begin(address, name)
    limits.finish(attempt, wrong_password=is_wrong)


def seconds_to_wait(limits: SignInLimits, address: str, name: str) -> int:
    """0 when an attempt is accepted. The attempt leaves no trace."""
    try:
        guess(limits, address, name, is_wrong=False)
    except TooManyAttemptsError as error:
        return error.seconds
    return 0


def test_three_wrong_passwords_block_a_name_from_every_address(
    limits: SignInLimits, clock: Clock
) -> None:
    for number in range(3):
        assert seconds_to_wait(limits, ELSEWHERE, "anna") == 0
        guess(limits, f"192.0.2.{10 + number}", "anna")
        clock.advance(MINUTE)

    assert seconds_to_wait(limits, ELSEWHERE, "anna") == 14 * MINUTE
    assert seconds_to_wait(limits, ELSEWHERE, "ben") == 0
    clock.advance(14 * MINUTE - 1)
    assert seconds_to_wait(limits, ELSEWHERE, "anna") == 1
    clock.advance(1)
    assert seconds_to_wait(limits, ELSEWHERE, "anna") == 0


def test_five_wrong_passwords_block_an_address_for_every_name(
    limits: SignInLimits, clock: Clock
) -> None:
    for number in range(5):
        assert seconds_to_wait(limits, HERE, "anna") == 0
        guess(limits, HERE, f"person{number}")

    assert seconds_to_wait(limits, HERE, "anna") == 5 * MINUTE
    assert seconds_to_wait(limits, ELSEWHERE, "anna") == 0
    clock.advance(5 * MINUTE)
    assert seconds_to_wait(limits, HERE, "anna") == 0


def test_wrong_passwords_spread_over_more_time_do_not_block(
    limits: SignInLimits, clock: Clock
) -> None:
    for _ in range(10):
        guess(limits, HERE, "anna")
        clock.advance(7 * MINUTE + 30)

    assert seconds_to_wait(limits, HERE, "anna") == 0


def test_after_a_block_three_new_guesses_are_possible_and_not_more(
    limits: SignInLimits, clock: Clock
) -> None:
    for _ in range(3):
        for _ in range(3):
            guess(limits, HERE, "anna")
        assert seconds_to_wait(limits, ELSEWHERE, "anna") == 15 * MINUTE
        clock.advance(15 * MINUTE)


def test_a_right_password_does_not_clear_the_count(limits: SignInLimits) -> None:
    """Otherwise a person could sign in with their own name between guesses at other names."""
    for number in range(5):
        guess(limits, HERE, f"person{number}")
        if number < 4:
            guess(limits, HERE, "attacker", is_wrong=False)

    assert seconds_to_wait(limits, HERE, "anna") > 0


@pytest.mark.parametrize(
    ("name", "other"),
    [
        ("anna", "ANNA"),
        ("anna", " anna "),
        ("anna", "ａｎｎａ"),
        ("straße", "STRASSE"),
        ("anna lee", "anna  \u00a0 lee"),
        ("anna", "an\u200bna\u00ad"),
        ("josé", "jose\u2060\u0301"),
        ("anna lee", "anna \u200b lee"),
    ],
)
def test_another_spelling_of_a_name_has_no_guesses_of_its_own(
    limits: SignInLimits, name: str, other: str
) -> None:
    for spelling in (name, name.capitalize(), other):
        guess(limits, HERE, spelling)

    assert seconds_to_wait(limits, ELSEWHERE, name) > 0


def test_names_that_look_different_have_counts_of_their_own(limits: SignInLimits) -> None:
    for _ in range(3):
        guess(limits, HERE, "anna lee")

    assert seconds_to_wait(limits, ELSEWHERE, "annalee") == 0


def test_attempts_that_still_run_count(limits: SignInLimits) -> None:
    running = [limits.begin(f"192.0.2.{number}", "anna") for number in range(3)]

    with pytest.raises(SignInBusyError):
        limits.begin(HERE, "anna")

    limits.finish(running[0], wrong_password=False)
    assert seconds_to_wait(limits, HERE, "anna") == 0
    for attempt in running[1:]:
        limits.finish(attempt, wrong_password=True)
    guess(limits, HERE, "anna")
    assert seconds_to_wait(limits, HERE, "anna") == 15 * MINUTE


def test_a_reached_limit_is_said_also_when_the_other_count_is_only_busy(
    limits: SignInLimits,
) -> None:
    for _ in range(3):
        guess(limits, ELSEWHERE, "anna")
    for number in range(5):
        limits.begin(HERE, f"person{number}")

    assert seconds_to_wait(limits, HERE, "anna") == 15 * MINUTE


def test_an_attempt_refused_for_its_name_takes_no_place_of_its_address(
    limits: SignInLimits,
) -> None:
    for _ in range(3):
        guess(limits, ELSEWHERE, "anna")
    for _ in range(20):
        assert seconds_to_wait(limits, HERE, "anna") > 0

    assert seconds_to_wait(limits, HERE, "ben") == 0


def test_the_memory_for_counting_has_a_maximum_that_opens_no_way_around(
    limits: SignInLimits, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sign_in_limits, "_MOST_KEYS", 50)
    for _ in range(3):
        guess(limits, HERE, "anna")
    for number in range(200):
        with suppress(TooManyAttemptsError):
            guess(limits, f"198.51.100.{number}", f"person{number}")

    assert all(len(counter._counts) <= 50 for counter in (limits._addresses, limits._names))
    # The block was not pushed out, and a name that cannot be counted is refused.
    assert seconds_to_wait(limits, ELSEWHERE, "anna") > 0
    assert seconds_to_wait(limits, ELSEWHERE, "new") > 0
    clock.advance(15 * MINUTE)
    assert seconds_to_wait(limits, ELSEWHERE, "new") == 0


def test_the_maximum_is_the_documented_one() -> None:
    assert sign_in_limits._MOST_KEYS == 10_000


def test_a_full_list_still_counts_the_names_that_are_in_it(
    limits: SignInLimits, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sign_in_limits, "_MOST_KEYS", 1)
    guess(limits, HERE, "anna")

    guess(limits, HERE, "anna")
    guess(limits, HERE, "anna")

    with pytest.raises(TooManyAttemptsError):
        guess(limits, HERE, "anna")


def test_a_full_list_is_searched_at_most_once_a_second(
    limits: SignInLimits, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sign_in_limits, "_MOST_KEYS", 1)
    guess(limits, HERE, "anna")
    clock.advance(15 * MINUTE - 0.5)
    assert seconds_to_wait(limits, HERE, "new") > 0

    clock.advance(0.6)
    assert seconds_to_wait(limits, HERE, "new") > 0
    clock.advance(0.5)
    assert seconds_to_wait(limits, HERE, "new") == 0


def test_attempts_without_a_wrong_password_take_no_memory(limits: SignInLimits) -> None:
    for number in range(100):
        guess(limits, HERE, f"person{number}", is_wrong=False)

    assert [len(counter._counts) for counter in (limits._addresses, limits._names)] == [0, 0]


def test_the_counts_do_not_hold_what_was_typed_as_a_name(limits: SignInLimits) -> None:
    """People sometimes type their password there."""
    typed = secrets.token_urlsafe(24)

    attempt = limits.begin(HERE, typed)
    limits.finish(attempt, wrong_password=True)

    shown = f"{attempt!r}{[vars(counter) for counter in (limits._addresses, limits._names)]!r}"
    assert typed.casefold() not in shown.casefold()


@pytest.fixture
def wazuh() -> FakeWazuh:
    return FakeWazuh({"anna": secrets.token_urlsafe(24), "ben": secrets.token_urlsafe(24)})


@pytest.fixture
def app(wazuh: FakeWazuh, clock: Clock) -> ASGIApp:
    app = create_app(clock=clock)
    connect(app, wazuh)
    return app


type SignIn = Callable[..., Awaitable[httpx2.Response]]


def sign_in_from(app: ASGIApp, address: str) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app, client=(address, 50_000)),
        base_url="http://testserver",
        headers={"Origin": "http://testserver"},
    )


async def send(client: httpx2.AsyncClient, name: str, password: str, **headers: str) -> int:
    body = {"name": name, "password": password}
    return (await client.post("/sign-in", json=body, headers=headers)).status_code


@pytest.mark.anyio
async def test_a_person_is_refused_after_three_wrong_passwords(
    app: ASGIApp, wazuh: FakeWazuh, clock: Clock
) -> None:
    async with sign_in_from(app, HERE) as here, sign_in_from(app, ELSEWHERE) as elsewhere:
        assert [await send(here, "anna", "wrong") for _ in range(4)] == [401, 401, 401, 429]
        assert await send(elsewhere, "anna", wazuh.passwords["anna"]) == 429
        assert await send(here, "ben", wazuh.passwords["ben"]) == 204
        clock.advance(15 * MINUTE)
        assert await send(elsewhere, "anna", wazuh.passwords["anna"]) == 204


@pytest.mark.anyio
async def test_an_address_is_refused_after_five_wrong_passwords(
    app: ASGIApp, wazuh: FakeWazuh, clock: Clock
) -> None:
    async with sign_in_from(app, HERE) as here, sign_in_from(app, ELSEWHERE) as elsewhere:
        answers = [await send(here, f"person{number}", "wrong") for number in range(6)]
        assert answers == [401] * 5 + [429]
        assert await send(here, "anna", wazuh.passwords["anna"]) == 429
        assert await send(elsewhere, "anna", wazuh.passwords["anna"]) == 204
        clock.advance(5 * MINUTE)
        assert await send(here, "anna", wazuh.passwords["anna"]) == 204


@pytest.mark.anyio
@pytest.mark.parametrize("fault", ["down", 500, 429, 403])
async def test_a_wazuh_that_is_down_blocks_nobody(
    app: ASGIApp, wazuh: FakeWazuh, fault: str | int
) -> None:
    async with sign_in_from(app, HERE) as here:
        if fault == "down":
            wazuh.is_down = True
        else:
            wazuh.status = fault
        assert 401 not in [await send(here, "anna", "wrong") for _ in range(10)]
        wazuh.is_down, wazuh.status = False, None

        assert await send(here, "anna", wazuh.passwords["anna"]) == 204


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("name", "address", "most"),
    [
        pytest.param("anna", "192.0.2.{}", 3, id="one name, many addresses"),
        pytest.param("person{}", HERE, 5, id="one address, many names"),
    ],
)
async def test_many_attempts_at_the_same_time_do_not_get_past_a_limit(
    app: ASGIApp, wazuh: FakeWazuh, name: str, address: str, most: int
) -> None:
    wazuh.may_answer.clear()
    clients = [sign_in_from(app, address.format(number)) for number in range(1, 31)]
    requests = [
        asyncio.create_task(send(client, name.format(number), "wrong"))
        for number, client in enumerate(clients)
    ]
    async with asyncio.timeout(10):
        # Everybody who gets past the limit is now waiting for Wazuh.
        waiting = set(requests)
        while len(waiting) > most:
            _, waiting = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
        assert len(wazuh.logins) == most
        wazuh.may_answer.set()
        answers = await asyncio.gather(*requests)
    for client in clients:
        await client.aclose()

    # The others were not refused for a wrong password, so they hear only that it is busy.
    assert sorted(answers) == [401] * most + [503] * (len(requests) - most)
    assert len(wazuh.logins) == most
    async with sign_in_from(app, address.format(1)) as client:
        assert await send(client, name.format(1), "wrong") == 429


@pytest.mark.anyio
@pytest.mark.parametrize(("is_down", "expected"), [(False, 204), (True, 503)])
async def test_right_passwords_at_the_same_moment_reach_no_limit(
    app: ASGIApp, clock: Clock, is_down: bool, expected: int
) -> None:
    people = {f"person{number}": secrets.token_urlsafe(24) for number in range(8)}
    wazuh = FakeWazuh(people)
    connect(app, wazuh)
    wazuh.is_down = is_down
    wazuh.may_answer.clear()
    async with sign_in_from(app, HERE) as here:

        async def sign_in(name: str) -> httpx2.Response:
            return await here.post("/sign-in", json={"name": name, "password": people[name]})

        first = [asyncio.create_task(sign_in(name)) for name in list(people)[:5]]
        await wazuh.wait_for_logins(5)
        others = [await sign_in(name) for name in list(people)[5:]]
        wazuh.may_answer.set()
        answers = await asyncio.gather(*first)
        later = [await sign_in(name) for name in list(people)[5:]]

    assert [answer.status_code for answer in answers] == [expected] * 5
    for answer in others:
        assert (answer.status_code, answer.json()) == (
            503,
            {"detail": "The sign-in is busy. Try again in a moment."},
        )
        assert answer.headers["Retry-After"] == "1"
    assert [answer.status_code for answer in later] == [expected] * 3


@pytest.mark.anyio
async def test_a_cancelled_attempt_gives_its_place_back(app: ASGIApp, wazuh: FakeWazuh) -> None:
    async with sign_in_from(app, HERE) as here:
        wazuh.may_answer.clear()
        for number in range(1, 7):
            request = asyncio.create_task(send(here, "anna", "wrong"))
            await wazuh.wait_for_logins(number)
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request
        wazuh.may_answer.set()

        assert await send(here, "anna", wazuh.passwords["anna"]) == 204


@pytest.mark.anyio
async def test_an_attempt_that_crashes_gives_its_place_back(
    app: ASGIApp, wazuh: FakeWazuh
) -> None:
    async with sign_in_from(app, HERE) as here:
        wazuh.crash = RuntimeError("a fault in our own code")
        for _ in range(6):
            with pytest.raises(RuntimeError, match="our own code"):
                await send(here, "anna", "wrong")
        wazuh.crash = None

        assert await send(here, "anna", wazuh.passwords["anna"]) == 204


@pytest.mark.anyio
async def test_a_false_forwarded_address_does_not_get_past_the_limit(
    app: ASGIApp, wazuh: FakeWazuh
) -> None:
    async with sign_in_from(app, HERE) as here:
        answers = [
            await send(here, f"person{number}", "wrong", **{"X-Forwarded-For": f"10.0.0.{number}"})
            for number in range(7)
        ]

    assert answers == [401] * 5 + [429] * 2


@pytest.mark.anyio
@pytest.mark.parametrize("proxy", ["", "172.18.0.5"])
async def test_a_false_forwarded_address_gives_no_second_set_of_attempts(
    monkeypatch: pytest.MonkeyPatch, wazuh: FakeWazuh, proxy: str
) -> None:
    """The header names the address that connects, as if the server had taken it from there."""
    monkeypatch.setenv("API_TRUSTED_PROXIES", proxy)
    app = create_app()
    connect(app, wazuh)
    honest = {"X-Forwarded-For": HERE} if proxy else {}
    false = {"X-Forwarded-For": f"{proxy}, {HERE}" if proxy else HERE}

    async with sign_in_from(app, proxy or HERE) as client:
        answers = [
            await send(client, f"person{number}", "wrong", **(honest if number < 5 else false))
            for number in range(8)
        ]

    assert answers[:5] == [401] * 5
    assert 401 not in answers[5:]


@pytest.mark.anyio
async def test_behind_a_named_proxy_each_person_has_an_address_of_their_own(
    monkeypatch: pytest.MonkeyPatch, wazuh: FakeWazuh
) -> None:
    proxy = "172.18.0.5"
    monkeypatch.setenv("API_TRUSTED_PROXIES", proxy)
    app = create_app()
    connect(app, wazuh)

    async def through_proxy(name: str, forwarded: str) -> int:
        async with sign_in_from(app, proxy) as client:
            return await send(client, name, "wrong", **{"X-Forwarded-For": forwarded})

    # The person wrote the first part, and the proxy added the last one.
    answers = [
        await through_proxy(f"person{number}", f"10.0.0.{number}, {HERE}") for number in range(6)
    ]

    assert answers == [401] * 5 + [429]
    assert await through_proxy("other", ELSEWHERE) == 401
