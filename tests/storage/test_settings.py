import os
import secrets
import subprocess
import sys
from pathlib import Path

import pytest
from attached_errors import text_of_error_and_attached

from knowledge_platform.storage import (
    DatabaseAccount,
    DatabaseSettings,
    DatabaseSettingsError,
    create_database_engine,
    load_database_settings,
)
from knowledge_platform.storage.database import connection_arguments

REPOSITORY = Path(__file__).parents[2]
ENVIRONMENT = {
    "DATABASE_HOST": "127.0.0.1",
    "DATABASE_PORT": "5442",
    "DATABASE_NAME": "knowledge",
    "DATABASE_OWNER_PASSWORD": "owner-value",
    "DATABASE_APP_PASSWORD": "app-value",
}


@pytest.mark.parametrize(
    ("account", "password"),
    [(DatabaseAccount.OWNER, "owner-value"), (DatabaseAccount.APP, "app-value")],
)
def test_each_account_gets_its_own_password(account: DatabaseAccount, password: str) -> None:
    settings = load_database_settings(ENVIRONMENT, account)

    assert settings.account is account
    assert settings.password.get_secret_value() == password


@pytest.mark.parametrize("missing", [name for name in ENVIRONMENT if "OWNER" not in name])
@pytest.mark.parametrize("empty", [True, False])
def test_names_a_missing_setting_without_showing_a_value(missing: str, empty: bool) -> None:
    rest = {name: value for name, value in ENVIRONMENT.items() if name != missing}

    with pytest.raises(DatabaseSettingsError, match=f"{missing}: is missing") as caught:
        load_database_settings(rest | ({missing: ""} if empty else {}), DatabaseAccount.APP)

    assert "-value" not in str(caught.value)
    assert caught.value.__cause__ is None


def test_the_app_account_does_not_need_the_owner_password() -> None:
    rest = {name: value for name, value in ENVIRONMENT.items() if "OWNER" not in name}

    assert load_database_settings(rest, DatabaseAccount.APP).password


def test_names_every_wrong_setting_at_once() -> None:
    wrong = ENVIRONMENT | {"DATABASE_PORT": "secret-port", "DATABASE_POOL_SIZE": "0"}

    with pytest.raises(DatabaseSettingsError) as caught:
        load_database_settings(wrong, DatabaseAccount.APP)

    assert "DATABASE_PORT" in str(caught.value)
    assert "DATABASE_POOL_SIZE" in str(caught.value)
    assert "secret-port" not in str(caught.value)


def test_a_missing_setting_does_not_attach_the_password() -> None:
    password = secrets.token_urlsafe(48)
    environment = ENVIRONMENT | {"DATABASE_HOST": "", "DATABASE_APP_PASSWORD": password}

    with pytest.raises(DatabaseSettingsError, match="DATABASE_HOST: is missing") as caught:
        load_database_settings(environment, DatabaseAccount.APP)

    assert password not in text_of_error_and_attached(caught.value)


@pytest.mark.parametrize(
    "name",
    [
        f"DATABASE_{field.upper()}"
        for field in DatabaseSettings.model_fields
        # Every text is a valid host, and the other two are not read from a variable of this form.
        if field not in {"host", "account", "password"}
    ],
)
def test_a_password_in_the_wrong_setting_is_not_attached(name: str) -> None:
    # 64 characters, one more than the name of a database can have.
    password = secrets.token_urlsafe(48)

    with pytest.raises(DatabaseSettingsError, match=f"{name}: ") as caught:
        load_database_settings(ENVIRONMENT | {name: password}, DatabaseAccount.APP)

    assert password not in text_of_error_and_attached(caught.value)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("DATABASE_PORT", "0"),
        ("DATABASE_PORT", "65536"),
        ("DATABASE_PORT", " 5442"),
        ("DATABASE_PORT", "5_442"),
        ("DATABASE_CONNECT_TIMEOUT_SECONDS", "61"),
        ("DATABASE_STATEMENT_TIMEOUT_SECONDS", "0"),
        ("DATABASE_STATEMENT_TIMEOUT_SECONDS", "301"),
        ("DATABASE_POOL_SIZE", "21"),
        ("DATABASE_POOL_TIMEOUT_SECONDS", "0"),
    ],
)
def test_rejects_a_number_outside_its_limits(name: str, value: str) -> None:
    with pytest.raises(DatabaseSettingsError, match=name):
        load_database_settings(ENVIRONMENT | {name: value}, DatabaseAccount.APP)


def test_the_password_does_not_show_when_settings_or_engine_are_printed() -> None:
    settings = load_database_settings(ENVIRONMENT, DatabaseAccount.APP)

    assert "app-value" not in repr(settings)
    assert "app-value" not in repr(create_database_engine(settings))


def test_a_connection_is_encrypted_unless_a_setting_turns_that_off() -> None:
    encrypted = load_database_settings(ENVIRONMENT, DatabaseAccount.APP)
    local = load_database_settings(
        ENVIRONMENT | {"DATABASE_SSL_MODE": "disable"}, DatabaseAccount.APP
    )

    assert connection_arguments(encrypted, statement_timeout_seconds=1)["sslmode"] == "verify-full"
    assert connection_arguments(local, statement_timeout_seconds=1)["sslmode"] == "disable"


@pytest.mark.parametrize("weak", ["prefer", "allow", "require"])
def test_refuses_encryption_that_does_not_check_the_server(weak: str) -> None:
    with pytest.raises(DatabaseSettingsError, match="DATABASE_SSL_MODE"):
        load_database_settings(ENVIRONMENT | {"DATABASE_SSL_MODE": weak}, DatabaseAccount.APP)


def test_every_connection_has_its_limits() -> None:
    settings = load_database_settings(ENVIRONMENT, DatabaseAccount.APP)
    arguments = connection_arguments(settings, statement_timeout_seconds=900)

    assert arguments["connect_timeout"] == settings.connect_timeout_seconds
    assert arguments["options"] == "-c statement_timeout=900000 -c timezone=UTC"
    assert arguments["keepalives"] == 1
    # A long statement limit must not make a lost network go unnoticed.
    assert arguments["tcp_user_timeout"] == 25_000
    assert arguments["require_auth"] == "scram-sha-256"


def test_a_failed_test_run_does_not_show_the_password() -> None:
    # Port 1 answers nobody, so every test that needs the database fails.
    result = subprocess.run(  # noqa: S603 - runs our own tests
        [sys.executable, "-m", "pytest", "tests/storage/test_database.py", "-x"],
        cwd=REPOSITORY,
        env=os.environ
        | ENVIRONMENT
        | {
            "DATABASE_PORT": "1",
            "DATABASE_SSL_MODE": "disable",
            "DATABASE_CONNECT_TIMEOUT_SECONDS": "2",
            "CI": "true",
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "1 error" in output
    assert "OperationalError" in output or "ConnectionTimeout" in output
    assert "owner-value" not in output
