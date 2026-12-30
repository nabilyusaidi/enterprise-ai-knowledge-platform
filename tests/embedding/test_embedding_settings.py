import re
from pathlib import Path

import pytest

from knowledge_platform.embedding import (
    EmbeddingClient,
    EmbeddingSettingsError,
    load_embedding_settings,
)

PLATFORM = Path(__file__).parents[2] / "deploy" / "platform"


def test_the_defaults_fit_the_server_in_compose() -> None:
    compose = (PLATFORM / "compose.yaml").read_text(encoding="utf-8")
    model = re.search(r"--model-id=(\S+)", compose)
    revision = re.search(r"--revision=(\S+)", compose)
    port = re.search(r"EMBEDDINGS_PORT:-(\d+)", compose)
    assert model
    assert revision
    assert port

    settings = load_embedding_settings({})

    assert settings.url == f"http://127.0.0.1:{port[1]}"
    # Another revision gives other embeddings, so the stored version has to change with it.
    assert settings.model.version == f"{model[1]}@{revision[1]}"


def test_the_example_file_shows_the_defaults() -> None:
    example = (PLATFORM / ".env.example").read_text(encoding="utf-8")
    shown = dict(re.findall(r"^# (EMBEDDINGS_(?!PORT)\w+)=(.*)$", example, re.MULTILINE))

    assert set(shown) == {
        "EMBEDDINGS_URL",
        "EMBEDDINGS_MODEL",
        "EMBEDDINGS_BATCH_SIZE",
        "EMBEDDINGS_TIMEOUT_SECONDS",
    }
    assert load_embedding_settings(shown) == load_embedding_settings({})


def test_an_empty_variable_counts_as_missing() -> None:
    assert load_embedding_settings({"EMBEDDINGS_URL": ""}) == load_embedding_settings({})


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://embeddings", "http://embeddings"),
        ("https://models.internal:8443/", "https://models.internal:8443"),
        ("http://[::1]:8090", "http://[::1]:8090"),
    ],
)
def test_accepts_the_address_of_a_server(value: str, expected: str) -> None:
    assert load_embedding_settings({"EMBEDDINGS_URL": value}).url == expected


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("EMBEDDINGS_URL", "secret-host:8090"),
        ("EMBEDDINGS_URL", "ftp://secret-host"),
        ("EMBEDDINGS_URL", "http://user:secret-word@host"),
        ("EMBEDDINGS_URL", "http://secret-host/v1"),
        ("EMBEDDINGS_URL", "http://secret-host?key=1"),
        ("EMBEDDINGS_URL", "http://secret-host:65536"),
        ("EMBEDDINGS_URL", "http://secret-host:0"),
        ("EMBEDDINGS_URL", "http://10.0.0.300"),
        ("EMBEDDINGS_URL", "http://1.2.3.04"),
        ("EMBEDDINGS_URL", "http://[1]"),
        ("EMBEDDINGS_URL", "http://secret-host\n"),
        ("EMBEDDINGS_MODEL", "secret/model"),
        ("EMBEDDINGS_BATCH_SIZE", "0"),
        ("EMBEDDINGS_BATCH_SIZE", "33"),
        ("EMBEDDINGS_BATCH_SIZE", "1_0"),
        ("EMBEDDINGS_TIMEOUT_SECONDS", "0"),
        ("EMBEDDINGS_TIMEOUT_SECONDS", "121"),
        ("EMBEDDINGS_TIMEOUT_SECONDS", "1e1"),
    ],
)
def test_refuses_a_wrong_setting_without_showing_it(name: str, value: str) -> None:
    with pytest.raises(EmbeddingSettingsError, match=name) as caught:
        load_embedding_settings({name: value})

    assert "secret" not in str(caught.value)
    # The hidden cause would still hold the value.
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


@pytest.mark.parametrize(
    "host",
    [
        *("10.0.0.300", "1.2.3.04", "0x7f.0.0.1", "256.1.1.1", "1.2.3", "1.2.3.4.5"),
        *(
            "[1]",
            "[:::]",
            "[::::]",
            "[fe]",
            "[::1::]",
            "[1:2:3:4:5:6:7:8:9]",
            "[::ffff]",
            "[fe80::1]",
        ),
        *("-", ".", "a..b", "a.", "_", "xn--a", "xn--99999", "a" * 70, "embeddings", "my_host"),
    ],
)
def test_the_client_can_use_every_address_the_settings_accept(host: str) -> None:
    """Whichever addresses are refused, it happens here and not when the client is made."""
    url = f"http://{host}:8090"
    try:
        settings = load_embedding_settings({"EMBEDDINGS_URL": url})
    except EmbeddingSettingsError as error:
        message = str(error)
    else:
        EmbeddingClient(settings)
        return
    assert "EMBEDDINGS_URL" in message
    assert url not in message


def test_names_every_wrong_setting_at_once() -> None:
    with pytest.raises(EmbeddingSettingsError) as caught:
        load_embedding_settings({"EMBEDDINGS_URL": "x", "EMBEDDINGS_BATCH_SIZE": "0"})

    assert "EMBEDDINGS_URL" in str(caught.value)
    assert "EMBEDDINGS_BATCH_SIZE" in str(caught.value)
