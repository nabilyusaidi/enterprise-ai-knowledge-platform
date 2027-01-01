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
