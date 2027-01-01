"""Checks the base address of the runbooks: which ones are accepted, and that errors hide them."""

import time

import pytest
from attached_errors import text_of_error_and_attached

from knowledge_platform.packs.wazuh import (
    RunbookSettings,
    RunbookSettingsError,
    load_runbook_settings,
)

VARIABLE = "PACK_WAZUH__RUNBOOKS_URL"


@pytest.mark.parametrize("environment", [{}, {VARIABLE: ""}], ids=["missing", "empty"])
def test_the_address_is_optional(environment: dict[str, str]) -> None:
    assert load_runbook_settings(environment) == RunbookSettings(url=None)


@pytest.mark.parametrize(
    "address",
    [
        "http://wiki",
        "https://wiki.internal",
        "https://wiki.internal:8443/runbooks",
        "http://127.0.0.1:8080/a/b",
        "http://[::1]:8080/a",
        "https://[2001:DB8::1]/a",
        "https://wiki.internal/a%20b/-/blob/main/v1.2/~nabil/a@b",
        "https://wiki.internal/...",
    ],
)
def test_a_slash_at_the_end_makes_no_difference(address: str) -> None:
    assert load_runbook_settings({VARIABLE: address}).url == address
    assert load_runbook_settings({VARIABLE: f"{address}/"}).url == address


@pytest.mark.parametrize(
    "address",
    [
        # No http or https
        "secret-host/runbooks",
        "//secret-host/runbooks",
        "ftp://secret-host",
        "file:///secret",
        "javascript:alert('secret')//",
        # No usable host
        "https://",
        "https:///secret",
        "https://:443/secret",
        "https://secret-host:0",
        "https://secret-host:65536",
        "https://secret-host:",
        "https://10.0.0.300/secret",
        "https://[1]/secret",
        "https://a..b/secret",
        # A user name or a password
        "https://secret@host/runbooks",
        "https://user:secret@host/runbooks",
        "https://:secret@host/runbooks",
        "https://user:secret@host:99999/runbooks",
        "https://user:secret/word@host/runbooks",
        # A query or a fragment, also an empty one
        "https://host/runbooks?key=secret",
        "https://host/runbooks?",
        "https://host/runbooks#secret",
        "https://host/runbooks#",
        "https://host?secret",
        "https://host#secret",
        # A path that a browser would change
        "https://host/secret/..",
        "https://host/secret/../other",
        "https://host/./secret",
        "https://host/secret/%2E%2e",
        "https://host/secret/.%2e/other",
        "https://host\\secret",
        "https://host/secret\\..",
        "https://host/secret//",
        "https://host//secret",
        # Characters that do not belong in an address
        " https://secret-host",
        "https://secret-host ",
        "https://secret-host\n",
        "https://host/secret word",
        "https://host/secret\x00",
        "https://host/secret%2",
        "https://host/secret%zz",
        'https://host/"secret"',
        "https://host/<secret>",
        "https://host/s\u00e9cret",
        " ",
    ],
)
def test_a_wrong_address_is_refused_without_showing_it(address: str) -> None:
    with pytest.raises(RunbookSettingsError, match=VARIABLE) as caught:
        load_runbook_settings({VARIABLE: address})

    assert "must be an http or https address" in str(caught.value)
    assert "secret" not in text_of_error_and_attached(caught.value)


def test_a_long_wrong_address_is_refused_quickly() -> None:
    started = time.monotonic()

    with pytest.raises(RunbookSettingsError):
        load_runbook_settings({VARIABLE: "https://host" + "/a%20" * 100_000 + "?"})
    assert time.monotonic() - started < 5
