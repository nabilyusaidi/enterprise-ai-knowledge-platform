"""Settings of the model server. Without an address there is no model."""

import re
from pathlib import Path
from secrets import token_urlsafe

import pytest
from attached_errors import text_of_error_and_attached

from knowledge_platform.agent import ModelSettings, ModelSettingsError, load_model_settings
from knowledge_platform.agent.model_settings import VARIABLES

GUIDE = Path(__file__).parents[2] / "docs" / "setup" / "model.md"
COMPLETE = {
    "MODEL_URL": "http://127.0.0.1:8000",
    "MODEL_NAME": "Qwen/Qwen3-8B-AWQ",
    "MODEL_VERSION": "0123456789abcdef0123456789abcdef01234567",
}
LIMITS = {
    "MODEL_MAX_INPUT_CHARACTERS": (1_000, 400_000),
    "MODEL_MAX_ANSWER_TOKENS": (100, 8_000),
    "MODEL_MAX_ANSWER_BYTES": (1_000, 200_000),
    "MODEL_MAX_CALLS": (1, 3),
    "MODEL_TIME_LIMIT_SECONDS": (5, 300),
}


def load(**changes: str) -> ModelSettings:
    settings = load_model_settings(COMPLETE | changes)
    assert settings is not None
    return settings


@pytest.mark.parametrize(
    "environment", [{}, {"MODEL_URL": ""}, {"MODEL_NAME": "a/b", "MODEL_MAX_CALLS": "wrong"}]
)
def test_without_an_address_no_model_is_used(environment: dict[str, str]) -> None:
    assert load_model_settings(environment) is None


def test_the_address_the_model_and_its_version_are_read() -> None:
    settings = load(MODEL_URL="http://127.0.0.1:8000/")

    assert settings.url == "http://127.0.0.1:8000"
    assert settings.served_name == "Qwen/Qwen3-8B-AWQ@0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize("url", ["http://127.0.0.1", "http://127.0.0.1:1", "http://[::1]:8000"])
def test_an_unencrypted_address_on_the_same_computer_is_accepted(url: str) -> None:
    assert load(MODEL_URL=url).url == url


@pytest.mark.parametrize(
    "url",
    [
        "http://10.20.30.40:8000",
        "http://models.internal:8000",
        "http://0.0.0.0:8000",
        # The name can be pointed at another computer.
        "http://localhost:8000",
        "http://127.0.0.1.attacker.test:8000",
        "http://127.0.0.1@attacker.test",
        "http://127.0.0.1\\@attacker.test",
        "http://127.0.0.1#@attacker.test",
        "http://2130706433:8000",
        "HTTP://10.20.30.40",
        "http://[::ffff:10.20.30.40]:8000",
    ],
)
def test_an_unencrypted_address_of_another_computer_is_refused(url: str) -> None:
    with pytest.raises(ModelSettingsError, match="MODEL_URL: .*https"):
        load(MODEL_URL=url, MODEL_CERTIFICATE_AUTHORITY="/ca.pem")


@pytest.mark.parametrize(
    "url",
    [
        "127.0.0.1:8000",
        "ftp://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:8000/v1",
        "http://127.0.0.1:8000?x=1",
        "http://127.0.0.1:8000\n",
        " http://127.0.0.1:8000",
        "https://",
        "https://a b",
        "https://a..b:8000",
        "https://.a",
        "https://a.",
        "https://.",
        "https://-a.b",
        "https://a-.b",
    ],
)
def test_an_address_of_another_form_is_refused(url: str) -> None:
    with pytest.raises(ModelSettingsError, match="MODEL_URL"):
        load(MODEL_URL=url, MODEL_CERTIFICATE_AUTHORITY="/ca.pem")


def test_an_encrypted_address_needs_the_certificate_authority() -> None:
    with pytest.raises(ModelSettingsError, match="MODEL_CERTIFICATE_AUTHORITY: .*https"):
        load(MODEL_URL="https://models.internal:8000")
    # Without its own authority, every public one would be trusted.
    with pytest.raises(ModelSettingsError, match="MODEL_"):
        load(MODEL_URL="HTTPS://models.internal:8000")

    settings = load(
        MODEL_URL="https://models.internal:8000", MODEL_CERTIFICATE_AUTHORITY="/ca.pem"
    )
    assert settings.certificate_authority == Path("/ca.pem")


@pytest.mark.parametrize("host", ["Models_1.internal", "10.20.30.40", "[::1]", "a-b"])
def test_an_ordinary_name_of_a_host_is_accepted(host: str) -> None:
    url = f"https://{host}:8000"

    assert load(MODEL_URL=url, MODEL_CERTIFICATE_AUTHORITY="/ca.pem").url == url


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_an_error_does_not_repeat_a_password(scheme: str) -> None:
    password = token_urlsafe()
    with pytest.raises(ModelSettingsError, match="MODEL_URL") as caught:
        load(MODEL_URL=f"{scheme}://person:{password}@127.0.0.1:8000")

    assert password not in text_of_error_and_attached(caught.value)
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("MODEL_NAME", ""),
        ("MODEL_NAME", "two words"),
        ("MODEL_NAME", "a/b@other"),
        ("MODEL_NAME", "a\nb"),
        ("MODEL_VERSION", ""),
        # A branch or a short form can mean another model tomorrow.
        ("MODEL_VERSION", "main"),
        ("MODEL_VERSION", "0123456"),
        ("MODEL_VERSION", "0123456789ABCDEF0123456789ABCDEF01234567"),
    ],
)
def test_the_name_and_the_exact_version_are_needed(variable: str, value: str) -> None:
    with pytest.raises(ModelSettingsError, match=variable):
        load(**{variable: value})


@pytest.mark.parametrize(("variable", "limits"), LIMITS.items())
def test_every_number_has_a_minimum_and_a_maximum(variable: str, limits: tuple[int, int]) -> None:
    lowest, highest = limits
    for accepted in limits:
        load(**{variable: str(accepted)})
    for refused in (str(lowest - 1), str(highest + 1), "1e3", " 5 ", "1_000", "-5", "five"):
        with pytest.raises(ModelSettingsError, match=variable):
            load(**{variable: refused})


def test_every_number_is_in_the_table_above() -> None:
    numbers = {
        VARIABLES[name]
        for name, field in ModelSettings.model_fields.items()
        if field.annotation is int
    }

    assert numbers == set(LIMITS)
    assert set(VARIABLES) == set(ModelSettings.model_fields)


def test_every_problem_is_named_at_once() -> None:
    with pytest.raises(ModelSettingsError) as caught:
        load_model_settings({"MODEL_URL": "http://127.0.0.1", "MODEL_MAX_CALLS": "9"})

    assert "MODEL_NAME: is missing" in str(caught.value)
    assert "MODEL_VERSION: is missing" in str(caught.value)
    assert "MODEL_MAX_CALLS" in str(caught.value)


def test_the_guide_lists_every_setting_with_its_default_and_limits() -> None:
    rows = dict(
        re.findall(r"^\| `(MODEL_\w+)` \| (.*) \|$", GUIDE.read_text(encoding="utf-8"), re.M)
    )

    assert set(rows) == set(VARIABLES.values())
    defaults = load()
    for name, variable in VARIABLES.items():
        if variable in LIMITS:
            lowest, highest = LIMITS[variable]
            assert f"`{getattr(defaults, name)}`" in rows[variable]
            assert f"from {lowest:,} to {highest:,}" in rows[variable]
