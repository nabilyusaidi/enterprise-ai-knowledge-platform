"""The sign-in against a real Wazuh indexer, see docs/setup/test-indexer.md."""

from collections.abc import Iterator

import pytest
from app_routes import WEBSITE, fastapi_of
from fastapi.testclient import TestClient
from wazuh_indexer import WazuhIndexer, open_test_indexer

from knowledge_platform.api.app import create_app

pytestmark = pytest.mark.wazuh_indexer


@pytest.fixture(scope="module")
def wazuh() -> WazuhIndexer:
    indexer = open_test_indexer()
    indexer.wait_until_ready()
    return indexer


@pytest.fixture
def client(wazuh: WazuhIndexer, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    settings = wazuh.script_settings()
    monkeypatch.setenv("PACK_WAZUH__INDEXER_URL", f"https://{settings['INDEXER_ADDRESS']}")
    monkeypatch.setenv("PACK_WAZUH__INDEXER_INSTANCE", "lab")
    monkeypatch.setenv(
        "PACK_WAZUH__INDEXER_CERTIFICATE_AUTHORITY", settings["INDEXER_CERTIFICATE_AUTHORITY"]
    )
    monkeypatch.setenv("PACK_WAZUH__INDEXER_SERVER_NAME", settings["INDEXER_SERVER_NAME"])
    with TestClient(create_app(), headers={"Origin": WEBSITE}) as client:
        yield client


def sign_in(client: TestClient, name: str, password: str) -> int:
    return client.post("/sign-in", json={"name": name, "password": password}).status_code


# `nobody` may not read any alert. The password is right all the same.
@pytest.mark.parametrize("user", ["everything", "limited", "nobody"])
def test_a_person_signs_in_with_their_wazuh_password(
    client: TestClient, wazuh: WazuhIndexer, user: str
) -> None:
    assert sign_in(client, user, wazuh.password(user)) == 204
    assert sign_in(client, user, "wrong") == 401
    assert sign_in(client, "no-such-person", "wrong") == 401


def test_a_silent_wazuh_is_not_a_wrong_password(
    client: TestClient, wazuh: WazuhIndexer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PACK_WAZUH__INDEXER_TIMEOUT_SECONDS", "1")
    impatient = TestClient(create_app(), headers={"Origin": WEBSITE})
    with wazuh.silent():
        assert [sign_in(impatient, "limited", "wrong") for _ in range(4)] == [503] * 4

    assert sign_in(impatient, "limited", wazuh.password("limited")) == 204


def test_a_changed_password_is_refused(client: TestClient, wazuh: WazuhIndexer) -> None:
    """Against the real server, because a login that it remembers could still be accepted."""
    user = "/_plugins/_security/api/internalusers/changes"
    first, second = (wazuh.password("limited") + end for end in ("-first", "-second"))
    wazuh.admin("PUT", user, {"password": first})
    try:
        assert sign_in(client, "changes", first) == 204
        wazuh.admin("PUT", user, {"password": second})

        assert sign_in(client, "changes", first) == 401
        assert sign_in(client, "changes", second) == 204
        assert len(fastapi_of(client.app).state.sessions._sessions) == 2
    finally:
        wazuh.admin("DELETE", user)
