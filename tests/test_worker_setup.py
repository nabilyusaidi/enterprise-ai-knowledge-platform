"""Checks the settings of the worker's container without starting it."""

import os
import re
import subprocess
from pathlib import Path

import pytest
from wazuh_samples import RUNBOOK_DOCUMENTS, read_assets

from knowledge_platform.embedding.settings import MAX_TIMEOUT_SECONDS
from knowledge_platform.ingestion import split_text
from knowledge_platform.ingestion.missing_embeddings import EXTRA_SECONDS
from knowledge_platform.packs.wazuh import PACK

ROOT = Path(__file__).parents[1]
DEPLOY_FOLDER = ROOT / "deploy" / "platform"


def worker_service() -> str:
    text = (DEPLOY_FOLDER / "compose.yaml").read_text(encoding="utf-8")
    block = re.search(r"^  worker:\n((?:    .*\n|\n)+)", text, re.MULTILINE)
    assert block is not None
    return "\n".join(line.strip() for line in block[1].splitlines())


@pytest.mark.parametrize(
    "setting",
    [
        # A plain "docker compose up" must not start reading.
        "profiles: [worker]",
        "read_only: true\ncap_drop: [ALL]",
        'security_opt: ["no-new-privileges:true"]',
        "mem_limit: 512m",
        "pids_limit: 128",
        "source: ../../samples\ntarget: /samples\nread_only: true",
    ],
)
def test_the_worker_is_optional_limited_and_cannot_change_the_samples(setting: str) -> None:
    assert setting in worker_service()


def test_a_stop_leaves_time_for_the_longest_call_to_the_embedding_server() -> None:
    found = re.search(
        r"^stop_grace_period: (?:(\d+)m)?(?:(\d+)s)?$", worker_service(), re.MULTILINE
    )
    assert found is not None
    seconds = 60 * int(found[1] or 0) + int(found[2] or 0)

    # And ten seconds to save the answer.
    assert seconds >= MAX_TIMEOUT_SECONDS + EXTRA_SECONDS + 10


def test_the_worker_gets_only_its_own_password() -> None:
    service = worker_service()

    assert set(re.findall(r"\w+_PASSWORD", service)) == {"DATABASE_APP_PASSWORD"}
    # The file holds the passwords of all three accounts.
    assert "env_file" not in service


# The container has its own address for each of these, or its own folder.
FIXED = {
    "DATABASE_HOST",
    "DATABASE_PORT",
    "DATABASE_NAME",
    "DATABASE_SSL_MODE",
    "EMBEDDINGS_URL",
    "PACK_WAZUH__ALERTS_FOLDER",
    "PACK_WAZUH__RUNBOOKS_FOLDER",
    "PACK_WAZUH__ASSETS_FILE",
}
NOT_FOR_THE_WORKER = {"DATABASE_ADMIN_PASSWORD", "DATABASE_OWNER_PASSWORD", "EMBEDDINGS_PORT"}


def test_every_setting_in_the_example_reaches_the_container_or_is_fixed_on_purpose() -> None:
    example = (DEPLOY_FOLDER / ".env.example").read_text(encoding="utf-8")
    names = set(re.findall(r"^(?:# )?([A-Z][A-Z0-9_]+)=", example, re.MULTILINE))
    values = dict(re.findall(r"^([A-Z][A-Z0-9_]+): (.+)$", worker_service(), re.MULTILINE))

    passed = {name for name, value in values.items() if value.startswith(f"${{{name}:")}
    assert values.keys() - passed == FIXED
    assert passed == names - FIXED - NOT_FOR_THE_WORKER


def test_the_sample_paths_of_the_container_exist() -> None:
    paths = re.findall(r"^PACK_WAZUH__(\w+): /samples/(\S+)$", worker_service(), re.MULTILINE)

    assert {name for name, _ in paths} == {"ALERTS_FOLDER", "RUNBOOKS_FOLDER", "ASSETS_FILE"}
    assert all((ROOT / "samples" / path).exists() for _, path in paths)
    settings = {name.lower(): str(ROOT / "samples" / path) for name, path in paths}
    names = {"alerts_instance": "lab", "files_instance": "repository"}
    assert len(PACK.connectors(settings | names)) == len(PACK.sources)


def test_the_guide_and_the_check_name_the_numbers_of_the_samples() -> None:
    guide = (ROOT / "docs" / "setup" / "samples.md").read_text(encoding="utf-8")
    check = (DEPLOY_FOLDER / "check-worker.sh").read_text(encoding="utf-8")
    assets, runbooks = len(read_assets()), len(RUNBOOK_DOCUMENTS)
    chunks = sum(len(split_text(document.text)) for document in RUNBOOK_DOCUMENTS)

    assert f"110 alerts, {assets} assets and {runbooks} runbooks" in guide
    assert f"The answer is 110, {assets}, {runbooks}, {chunks} and {chunks}." in guide
    assert f'EXPECTED="110 alerts, {assets} assets, {runbooks} runbooks"' in check


def run_check(tmp_path: Path, *arguments: str, rows: str = "0") -> tuple[int, str, str]:
    """Run the check with a made-up docker. Return its exit code, its errors and the calls."""
    calls = tmp_path / "calls"
    calls.touch()
    docker = tmp_path / "docker"
    docker.write_text(
        f'#!/bin/sh\necho "$*" >>"{calls}"\ncase "$*" in *psql*) echo "{rows}" ;; esac\n',
        encoding="utf-8",
    )
    docker.chmod(0o755)
    result = subprocess.run(  # noqa: S603
        [DEPLOY_FOLDER / "check-worker.sh", *arguments],
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result.returncode, result.stderr, calls.read_text(encoding="utf-8")


def test_the_check_does_nothing_outside_ci_unless_asked(tmp_path: Path) -> None:
    code, errors, calls = run_check(tmp_path)

    assert code == 1
    assert "--store-samples" in errors
    assert calls == ""


def test_the_check_starts_nothing_when_the_database_holds_anything(tmp_path: Path) -> None:
    code, errors, calls = run_check(tmp_path, "--store-samples", rows="1")

    assert code == 1
    assert "not empty" in errors
    assert " run " not in calls


def test_the_check_stops_at_once_when_the_worker_stopped(tmp_path: Path) -> None:
    code, errors, calls = run_check(tmp_path, "--store-samples")

    assert code == 1
    assert "stopped by itself" in errors
    (started,) = re.findall(r" run .*--name (\S+)", calls)
    assert f"rm --force --volumes {started}" in calls
