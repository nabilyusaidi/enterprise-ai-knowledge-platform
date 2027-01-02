import importlib.util
import os
import re
import secrets
import shutil
import subprocess
import sys
import urllib.error
from collections.abc import Iterator
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from types import ModuleType
from uuid import uuid4

import pytest

LAB_FOLDER = Path(__file__).parents[1] / "deploy" / "wazuh" / "lab"
SCRIPT = LAB_FOLDER / "run_situation.py"
BUILD_TIMEOUT_SECONDS = 300
DOCKER_TIMEOUT_SECONDS = 60
# A killed test run skips its clean-up. The container then ends by itself after this time.
MACHINE_LIFETIME_SECONDS = 600
# Finds what a killed run left behind: docker ps --filter label=lab-machine-test
LEFTOVER_LABEL = "lab-machine-test"


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_situation", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Dataclasses look their module up here while the script loads.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = load_script()


def alert(rule_id: str, path: str = "") -> object:
    return lab.Alert(time="", rule_id=rule_id, level=5, description="", path=path)


def test_finds_nothing_missing_when_every_expected_alert_arrived() -> None:
    situation = lab.SITUATIONS["failed-then-success"]
    alerts = [alert(expected.rule_id) for expected in situation.expected_alerts]

    assert lab.missing_alerts(situation, alerts) == []


def test_reports_an_expected_alert_that_did_not_arrive() -> None:
    situation = lab.SITUATIONS["failed-then-success"]

    missing = lab.missing_alerts(situation, [alert("5760")])

    assert [expected.rule_id for expected in missing] == ["40112"]


def test_a_change_to_another_file_does_not_count() -> None:
    situation = lab.SITUATIONS["changed-file"]

    assert lab.missing_alerts(situation, [alert("550", "/etc/passwd")])
    assert not lab.missing_alerts(situation, [alert("550", "/etc/ssh/sshd_config")])


def test_reads_alerts_with_and_without_a_file_path() -> None:
    rule = {"id": "550", "level": 7, "description": "Integrity checksum changed."}
    response = {
        "hits": {
            "hits": [
                {"_source": {"timestamp": "t1", "rule": rule, "syscheck": {"path": "/etc/hosts"}}},
                {"_source": {"timestamp": "t2", "rule": rule}},
            ]
        }
    }

    assert [found.path for found in lab.parse_alerts(response)] == ["/etc/hosts", ""]


def test_reads_the_indexer_password(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("OTHER=1\nWAZUH_INDEXER_PASSWORD=a=b\n", encoding="utf-8")

    assert lab.read_indexer_password(env_file) == "a=b"


def test_says_when_the_indexer_password_is_missing(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("OTHER=1\n", encoding="utf-8")

    with pytest.raises(ValueError, match="WAZUH_INDEXER_PASSWORD is missing"):
        lab.read_indexer_password(env_file)


@pytest.fixture
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    """Moves the clock forward instead of sleeping."""
    clock = [0.0]

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(lab.time, "sleep", sleep)
    monkeypatch.setattr(lab.time, "monotonic", lambda: clock[0])


def answer_with(monkeypatch: pytest.MonkeyPatch, *answers: object) -> None:
    """Makes the indexer give these answers in order, then repeat the last one."""
    remaining = list(answers)

    def fetch(*_arguments: object) -> object:
        answer = remaining.pop(0) if len(remaining) > 1 else remaining[0]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(lab, "fetch_alerts", fetch)


def http_error(status: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://indexer", status, "", Message(), None)


NEW_USER = lab.SITUATIONS["new-user"]
SINCE = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.usefixtures("no_waiting")
def test_includes_alerts_that_arrive_just_after_the_expected_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    complete = [alert("5902"), alert("550")]
    answer_with(monkeypatch, [], [alert("5902")], complete)

    assert lab.wait_for_alerts(NEW_USER, "", SINCE) == complete


@pytest.mark.usefixtures("no_waiting")
def test_stops_waiting_when_the_alert_never_arrives(monkeypatch: pytest.MonkeyPatch) -> None:
    answer_with(monkeypatch, [])

    assert lab.wait_for_alerts(NEW_USER, "", SINCE) == []


@pytest.mark.usefixtures("no_waiting")
def test_asks_again_after_a_temporary_error(monkeypatch: pytest.MonkeyPatch) -> None:
    answer_with(monkeypatch, http_error(503), TimeoutError(), [alert("5902")])

    assert lab.wait_for_alerts(NEW_USER, "", SINCE) == [alert("5902")]


@pytest.mark.usefixtures("no_waiting")
def test_stops_at_once_when_the_sign_in_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    answer_with(monkeypatch, http_error(401), [alert("5902")])

    with pytest.raises(urllib.error.HTTPError):
        lab.wait_for_alerts(NEW_USER, "", SINCE)


@pytest.mark.parametrize(
    ("error", "advice"),
    [
        (FileNotFoundError(2, "", ".env"), "setup.sh"),
        (subprocess.CalledProcessError(1, "docker"), "docker compose --profile lab ps"),
        (urllib.error.URLError("refused"), "Check that Wazuh is running"),
    ],
)
def test_a_failure_says_what_to_do(
    error: Exception,
    advice: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail(_name: str) -> int:
        raise error

    monkeypatch.setattr(lab, "run", fail)
    monkeypatch.setattr(sys, "argv", ["run_situation.py", "new-user"])

    assert lab.main() == 1
    assert advice in capsys.readouterr().err


def test_the_dockerfile_switches_the_ssh_block_off() -> None:
    dockerfile = (LAB_FOLDER / "Dockerfile").read_text(encoding="utf-8")

    (settings,) = re.findall(
        r"printf '([^']*)' \\\n\s*> /etc/ssh/sshd_config\.d/lab\.conf", dockerfile
    )

    # The SSH server uses the first value it reads for a setting.
    penalties = [line for line in settings.split(r"\n") if "persourcepenalties" in line.lower()]
    assert penalties[:1] == ["PerSourcePenalties no"]


def docker(*arguments: str, timeout: int = DOCKER_TIMEOUT_SECONDS) -> str:
    """Returns what the command wrote, its errors included: the SSH server logs to both."""
    return subprocess.run(  # noqa: S603 - fixed commands
        ["docker", *arguments],  # noqa: S607
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
    ).stdout


def docker_answers() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        docker("info")
    except subprocess.SubprocessError:
        return False
    return True


@pytest.fixture(scope="module")
def lab_image() -> Iterator[str]:
    if not docker_answers():
        reason = "Docker is not running"
        if os.environ.get("CI"):
            pytest.fail(reason)
        pytest.skip(reason)
    tag = f"lab-machine-test:{uuid4().hex}"
    try:
        docker(
            *("build", "--tag", tag, "--label", LEFTOVER_LABEL, str(LAB_FOLDER)),
            timeout=BUILD_TIMEOUT_SECONDS,
        )
    except subprocess.CalledProcessError as error:
        pytest.fail(f"The lab image was not built:\n{error.stdout[-2000:]}")
    yield tag
    docker("image", "rm", tag)


@pytest.fixture
def ssh_machine(lab_image: str, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """A lab machine with only its SSH server, without any network. It signs in to itself."""
    name = f"lab-machine-test-{uuid4().hex}"
    monkeypatch.setenv("LAB_PASSWORD", secrets.token_urlsafe(24))
    start = (
        'echo "maria:${LAB_PASSWORD}" | chpasswd; '
        f"exec timeout {MACHINE_LIFETIME_SECONDS} /usr/sbin/sshd -D -e"
    )
    try:
        docker(
            *("run", "--detach", "--rm", "--init", "--name", name, "--network", "none"),
            *("--label", LEFTOVER_LABEL),
            *("--add-host", "db-01:127.0.0.1", "--env", "LAB_PASSWORD"),
            *(lab_image, "bash", "-ceu", start),
        )
        docker(
            *("exec", name, "timeout", "20", "bash", "-c"),
            "until (: < /dev/tcp/127.0.0.1/22) 2> /dev/null; do sleep 0.2; done",
        )
        yield name
    finally:
        # With --force this is no error when the container is already gone.
        docker("rm", "--force", name)


@pytest.mark.lab_image
def test_the_ssh_server_of_the_image_has_the_block_off(ssh_machine: str) -> None:
    settings = docker("exec", ssh_machine, "/usr/sbin/sshd", "-T")

    assert "persourcepenalties no" in settings.splitlines()


@pytest.mark.lab_image
def test_the_right_password_works_after_twenty_wrong_ones(
    ssh_machine: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run_in(_machine: str, script: str, *arguments: str) -> None:
        docker("exec", ssh_machine, "bash", "-ceu", script, "bash", *arguments)

    monkeypatch.setattr(lab, "run_in", run_in)

    lab.fail_logins("maria")
    lab.fail_logins("maria")
    lab.log_in("intruder", "id")

    log = docker("logs", ssh_machine)
    assert log.count("Failed password for maria") == 20
    assert log.count("Accepted password for maria") == 1
