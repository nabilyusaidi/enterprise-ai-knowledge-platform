import pytest
from attached_errors import text_of_error_and_attached

from knowledge_platform.api.settings import ApiSettingsError, load_api_settings


@pytest.mark.parametrize("environment", [{}, {"API_DOCS": ""}, {"API_DOCS": "off"}])
def test_the_docs_are_off_unless_turned_on(environment: dict[str, str]) -> None:
    assert load_api_settings(environment).docs == "off"


def test_the_docs_can_be_turned_on() -> None:
    assert load_api_settings({"API_DOCS": "on"}).docs == "on"


@pytest.mark.parametrize("value", ["secret-word", "ON", "true", "1", " on", "on\n"])
def test_refuses_a_wrong_value_without_showing_it(value: str) -> None:
    with pytest.raises(ApiSettingsError, match="API_DOCS: .*'off' or 'on'") as caught:
        load_api_settings({"API_DOCS": value})

    assert "secret-word" not in text_of_error_and_attached(caught.value)
    # An attached error would still hold the value.
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_the_session_limits_are_the_decided_ones_by_default() -> None:
    settings = load_api_settings({"API_SESSION_IDLE_MINUTES": ""})

    assert settings.session_idle_minutes == 30
    assert settings.session_total_hours == 8
    assert settings.session_limit == 100


def test_the_session_limits_can_be_stricter() -> None:
    settings = load_api_settings(
        {
            "API_SESSION_IDLE_MINUTES": "10",
            "API_SESSION_TOTAL_HOURS": "4",
            "API_SESSION_LIMIT": "5",
        }
    )

    assert settings.session_idle_minutes == 10
    assert settings.session_total_hours == 4
    assert settings.session_limit == 5


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        # Longer than the project owner decided.
        ("API_SESSION_IDLE_MINUTES", "31"),
        ("API_SESSION_TOTAL_HOURS", "9"),
        ("API_SESSION_LIMIT", "1001"),
        *(
            (variable, value)
            for variable in (
                "API_SESSION_IDLE_MINUTES",
                "API_SESSION_TOTAL_HOURS",
                "API_SESSION_LIMIT",
            )
            for value in ("0", "-1", "1_0", " 5", "5.0", "five")
        ),
    ],
)
def test_refuses_a_wrong_session_limit(variable: str, value: str) -> None:
    with pytest.raises(ApiSettingsError, match=variable) as caught:
        load_api_settings({variable: value})

    assert caught.value.__context__ is None
