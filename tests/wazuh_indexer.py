"""The temporary Wazuh indexer of deploy/wazuh/test-indexer, filled with alerts for the tests."""

import importlib.util
import json
import os
import ssl
import subprocess
import sys
import time
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from types import ModuleType
from uuid import uuid4

import httpx2
import pytest

from knowledge_platform.packs.wazuh import Indexer, IndexerSettings, WazuhLogin

CONNECTION = "WAZUH_TEST_INDEXER"
KEEP_ODD_ALERTS = Path(__file__).parents[1] / "deploy" / "wazuh" / "keep_odd_alerts.py"
# The template of Wazuh covers only indexes with this start.
INDEX_START = "wazuh-alerts-4.x-"
# A short form of what the manager stores at its start. This indexer runs without a manager.
PIPELINE = "/_ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline"
PIPELINE_OF_WAZUH = {
    "description": "Wazuh alerts pipeline",
    "processors": [
        {"json": {"field": "message", "add_to_root": True}},
        {"remove": {"field": "message", "ignore_missing": True, "ignore_failure": True}},
    ],
    "on_failure": [{"drop": {}}],
}
OWN_TEAM, OTHER_TEAM = "team_a", "team_b"
DOCKER_LIMIT_SECONDS = 60
READY_LIMIT_SECONDS = 90


class Recorder(httpx2.AsyncBaseTransport):
    """Passes every request on, and remembers it."""

    def __init__(self, context: ssl.SSLContext) -> None:
        self.requests: list[httpx2.Request] = []
        self._inner = httpx2.AsyncHTTPTransport(verify=context)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class WazuhIndexer:
    """What the tests may do with the indexer. Only `raw` and `load` go around our own code."""

    def __init__(self, connection_file: Path) -> None:
        self._file = connection_file
        self._read()

    def _read(self) -> None:
        self._connection = json.loads(self._file.read_text(encoding="utf-8"))
        authority = self._connection["certificate_authority"]
        self._context = ssl.create_default_context(cafile=authority)
        self._context.verify_flags &= ~ssl.VERIFY_X509_STRICT

    def password(self, user: str) -> str:
        return self._connection["users"][user]["password"]

    def script_settings(self) -> dict[str, str]:
        """The environment that makes our setup scripts use this indexer."""
        return {
            "INDEXER_ADDRESS": self._connection["url"].removeprefix("https://"),
            "INDEXER_SERVER_NAME": self._connection["server_name"],
            "INDEXER_CERTIFICATE_AUTHORITY": self._connection["certificate_authority"],
        }

    def connect(
        self,
        user: str = "everything",
        *,
        password: str | None = None,
        timeout_seconds: int = 20,
        recorded: bool = False,
    ) -> tuple[Indexer, Recorder | None]:
        """A connection of our own code, checked the way it checks the live one."""
        settings = IndexerSettings(
            url=self._connection["url"],
            instance="lab",
            certificate_authority=self._connection["certificate_authority"],
            server_name=self._connection["server_name"],
            timeout_seconds=timeout_seconds,
        )
        login = WazuhLogin(name=user, password=password or self.password(user))
        recorder = Recorder(self._context) if recorded else None
        return Indexer(settings, login, transport=recorder), recorder

    def raw(
        self, user: str, method: str, path: str, *, content: str | None = None
    ) -> httpx2.Response:
        with httpx2.Client(verify=self._context, trust_env=False, timeout=30) as client:
            return client.request(
                method,
                self._connection["url"] + path,
                content=content,
                headers={"content-type": "application/json"},
                auth=(user, self.password(user)),
                extensions={"sni_hostname": self._connection["server_name"]},
            )

    def admin(self, method: str, path: str, body: object = None) -> httpx2.Response:
        content = None if body is None else json.dumps(body)
        response = self.raw("admin", method, path, content=content)
        assert response.is_success, f"{method} {path}: {response.status_code} {response.text}"
        return response

    def load(self, documents: Iterable[tuple[str, Mapping[str, object]]]) -> None:
        """Store alerts, each in the index named with it, and make them searchable."""
        lines = [
            json.dumps(line)
            for index, document in documents
            for line in ({"index": {"_index": index, "_id": uuid4().hex}}, document)
        ]
        answer = self.raw("admin", "POST", "/_bulk?refresh=true", content="\n".join(lines) + "\n")
        result = answer.json()
        assert answer.is_success, answer.text
        assert not result["errors"], [
            item["index"]["error"] for item in result["items"] if "error" in item["index"]
        ][:3]

    def wait_until_ready(self) -> None:
        """An earlier run ends by starting the indexer again, which takes a while."""
        deadline = time.monotonic() + READY_LIMIT_SECONDS
        while True:
            status: object = None
            with suppress(httpx2.TransportError):
                status = self.raw(
                    "admin", "GET", "/_cluster/health?wait_for_status=yellow"
                ).status_code
            if status == httpx2.codes.OK:
                return
            assert time.monotonic() < deadline, f"the test indexer is not ready: {status}"
            time.sleep(0.3)

    def reset_pipeline(self) -> None:
        self.admin("PUT", PIPELINE, PIPELINE_OF_WAZUH)

    def remove_all_alerts(self) -> None:
        self.admin("DELETE", "/wazuh-alerts-*?expand_wildcards=all")

    @contextmanager
    def own_index(self, *alerts: Mapping[str, object], name: str = "") -> Iterator[str]:
        """An index for one test, removed afterwards, because every search covers all indexes."""
        index = name or f"{INDEX_START}own-{uuid4().hex[:8]}"
        try:
            if alerts:
                self.load((index, alert) for alert in alerts)
            yield index
        finally:
            self.admin("DELETE", f"/{index}?ignore_unavailable=true")

    @contextmanager
    def silent(self) -> Iterator[None]:
        """The indexer keeps its connections open but does not answer."""
        self._docker("pause")
        try:
            yield
        finally:
            self._docker("unpause")

    @contextmanager
    def stopped(self) -> Iterator[None]:
        self._docker("kill")
        try:
            yield
        finally:
            self._docker("start")
            # Docker picks a new port at each start.
            address = self._docker("port", "9200/tcp").split()[0]
            url = f"https://127.0.0.1:{address.rpartition(':')[2]}"
            new = self._file.with_suffix(".new")
            new.touch(mode=0o600)
            new.write_text(json.dumps(self._connection | {"url": url}), encoding="utf-8")
            new.replace(self._file)
            self._read()

    def _docker(self, command: str, *arguments: str) -> str:
        return subprocess.run(  # noqa: S603 - only the container of the test indexer
            ["docker", command, self._connection["container"], *arguments],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
            timeout=DOCKER_LIMIT_SECONDS,
        ).stdout


def open_test_indexer() -> WazuhIndexer:
    path = os.environ.get(CONNECTION)
    if not path:
        reason = f"{CONNECTION} is not set, see deploy/wazuh/test-indexer/start.sh"
        if os.environ.get("CI"):
            pytest.fail(reason)
        pytest.skip(reason)
    return WazuhIndexer(Path(path))


def load_script(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def keep_odd_alerts(
    indexer: WazuhIndexer, *, password: str = "", **settings: str
) -> subprocess.CompletedProcess[str]:
    """Runs the script on the test indexer, as the person who sets up Wazuh does."""
    return subprocess.run(  # noqa: S603 - our own script
        [sys.executable, KEEP_ODD_ALERTS],
        input=(password or indexer.password("admin")) + "\n",
        env={"PATH": os.environ["PATH"]} | indexer.script_settings() | settings,
        capture_output=True,
        text=True,
        timeout=DOCKER_LIMIT_SECONDS,
        check=False,
    )
