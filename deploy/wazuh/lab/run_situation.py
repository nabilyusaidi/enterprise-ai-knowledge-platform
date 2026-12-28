"""Runs one lab situation, then shows the alerts it created.

Usage: uv run python deploy/wazuh/lab/run_situation.py failed-logins

It acts only inside the lab containers of this project. It stops with an error when an
expected alert does not arrive.
"""

import argparse
import base64
import json
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path

WAZUH_FOLDER = Path(__file__).resolve().parents[1]
INDEXER_URL = "https://127.0.0.1:9200"
COMMAND_TIMEOUT_SECONDS = 60
REQUEST_TIMEOUT_SECONDS = 10
ALERT_WAIT_SECONDS = 60
ALERT_POLL_SECONDS = 3
# Related alerts can arrive just after the expected ones.
ALERT_SETTLE_SECONDS = 4
MAX_ALERTS = 500

# Wazuh raises its "many failures" alerts from the eighth failure within two minutes.
FAILED_LOGIN_COUNT = 10
# The SSH server starts to refuse connections from ten open sign-ins.
PARALLEL_LOGINS = 5
SSH_OPTIONS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"


@dataclass(frozen=True)
class ExpectedAlert:
    rule_id: str
    meaning: str
    # For file alerts: the start of the file's path. Other changes in /etc use the same rules.
    path_prefix: str = ""


@dataclass(frozen=True)
class Situation:
    description: str
    # The machine whose alerts are checked.
    machine: str
    expected_alerts: tuple[ExpectedAlert, ...]
    act: Callable[[str], None]


@dataclass(frozen=True)
class Alert:
    time: str
    rule_id: str
    level: int
    description: str
    path: str
    # The whole alert, as Wazuh stored it.
    source: Mapping[str, object] = field(default_factory=dict)


def run_in(machine: str, script: str, *arguments: str) -> None:
    """Runs a shell script inside a lab container."""
    command = ["docker", "compose", "exec", "-T", machine, "bash", "-ceu", script, "bash"]
    subprocess.run(  # noqa: S603 - fixed scripts, run inside the lab containers only
        [*command, *arguments],
        cwd=WAZUH_FOLDER,
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=COMMAND_TIMEOUT_SECONDS,
    )


def fail_logins(user: str) -> None:
    # sshpass ends with 5 for a wrong password, which xargs reports as 123. Anything else,
    # such as db-01 not answering, is a real error.
    script = f"""
        seq {FAILED_LOGIN_COUNT} | xargs -P {PARALLEL_LOGINS} -I {{}} \\
          sshpass -p wrong-{{}} ssh {SSH_OPTIONS} "$1@db-01" true \\
          2>/dev/null || test $? = 123
    """
    run_in("intruder", script, user)


def log_in(machine: str, remote_command: str) -> None:
    """Signs in to db-01 as maria with the right password, which the container already has."""
    script = f'SSHPASS="$LAB_PASSWORD" sshpass -e ssh {SSH_OPTIONS} maria@db-01 "$1"'
    run_in(machine, script, remote_command)


def failed_logins(_run_id: str) -> None:
    fail_logins("admin")
    fail_logins("maria")


def failed_then_success(_run_id: str) -> None:
    fail_logins("maria")
    log_in("intruder", "id")


def new_user(run_id: str) -> None:
    run_in("web-01", 'useradd --create-home "$1"', f"temp-{run_id}")


def changed_file(run_id: str) -> None:
    run_in("web-01", 'echo "# lab change $1" >> /etc/ssh/sshd_config', run_id)


def new_service(run_id: str) -> None:
    unit = "[Unit]\nDescription=Lab service\n\n[Service]\nExecStart=/bin/sleep infinity\n"
    script = 'printf "%s" "$2" > "/etc/systemd/system/$1.service"'
    run_in("web-01", script, f"lab-{run_id}", unit)


def normal_activity(_run_id: str) -> None:
    log_in("web-01", "uptime")
    # The first administrator command of an account has its own alert, so this runs two.
    # The password goes in through standard input, so it is not in the process list.
    script = f"""
        for command in "ls /root" "cat /etc/hostname"; do
          printf '%s\\n' "$LAB_PASSWORD" | SSHPASS="$LAB_PASSWORD" sshpass -e \\
            ssh {SSH_OPTIONS} maria@db-01 "sudo --stdin --prompt= $command"
        done
    """
    run_in("web-01", script)


SITUATIONS: Mapping[str, Situation] = {
    "failed-logins": Situation(
        description="An outsider tries passwords on db-01, for an unknown and a real account",
        machine="db-01",
        expected_alerts=(
            ExpectedAlert("5710", "sign-in with an unknown account"),
            ExpectedAlert("5712", "many tries with unknown accounts"),
            ExpectedAlert("5760", "wrong password"),
            ExpectedAlert("5763", "many wrong passwords"),
        ),
        act=failed_logins,
    ),
    "failed-then-success": Situation(
        description="An outsider tries passwords on db-01 and then gets in",
        machine="db-01",
        expected_alerts=(
            ExpectedAlert("5760", "wrong password"),
            # One event gives one alert, so this replaces the usual "successful sign-in" (5715).
            ExpectedAlert("40112", "success after many failures"),
        ),
        act=failed_then_success,
    ),
    "new-user": Situation(
        description="A new account is created on web-01",
        machine="web-01",
        expected_alerts=(ExpectedAlert("5902", "new account"),),
        act=new_user,
    ),
    "changed-file": Situation(
        description="The SSH settings on web-01 are changed",
        machine="web-01",
        expected_alerts=(ExpectedAlert("550", "file changed", "/etc/ssh/sshd_config"),),
        act=changed_file,
    ),
    "new-service": Situation(
        description="A new service file is added on web-01",
        machine="web-01",
        expected_alerts=(ExpectedAlert("554", "file added", "/etc/systemd/system/lab-"),),
        act=new_service,
    ),
    "normal-activity": Situation(
        description="maria signs in from web-01 to db-01 and runs two commands as administrator",
        machine="db-01",
        expected_alerts=(
            ExpectedAlert("5715", "successful sign-in"),
            ExpectedAlert("5402", "command run as administrator"),
        ),
        act=normal_activity,
    ),
}


def read_indexer_password(env_file: Path) -> str:
    for line in env_file.read_text(encoding="utf-8").splitlines():
        name, _, value = line.partition("=")
        if name == "WAZUH_INDEXER_PASSWORD" and value:
            return value
    raise ValueError(f"WAZUH_INDEXER_PASSWORD is missing in {env_file}")


def parse_alerts(response: Mapping[str, object]) -> list[Alert]:
    """Turns an indexer search response into alerts."""
    return [
        Alert(
            time=hit["_source"]["timestamp"],
            rule_id=hit["_source"]["rule"]["id"],
            level=hit["_source"]["rule"]["level"],
            description=hit["_source"]["rule"]["description"],
            path=hit["_source"].get("syscheck", {}).get("path", ""),
            source=hit["_source"],
        )
        for hit in response["hits"]["hits"]  # type: ignore[index]
    ]


def fetch_alerts(password: str, machine: str, since: datetime) -> list[Alert]:
    query = {
        "size": MAX_ALERTS,
        "sort": [{"timestamp": "asc"}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"agent.name": machine}},
                    {"range": {"timestamp": {"gte": since.isoformat()}}},
                ]
            }
        },
    }
    context = ssl.create_default_context(cafile=str(WAZUH_FOLDER / "local/certs/root-ca.pem"))
    # The certificate names the container, not this address. It is still checked against the CA.
    context.check_hostname = False
    # Wazuh's certificate tool leaves out a field that only the strict check asks for.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    credentials = base64.b64encode(f"admin:{password}".encode()).decode()
    request = urllib.request.Request(  # noqa: S310 - the address is fixed and uses https
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {credentials}"},
    )
    with urllib.request.urlopen(  # noqa: S310 - same fixed address
        request, timeout=REQUEST_TIMEOUT_SECONDS, context=context
    ) as response:
        return parse_alerts(json.load(response))


def missing_alerts(situation: Situation, alerts: list[Alert]) -> list[ExpectedAlert]:
    return [
        expected
        for expected in situation.expected_alerts
        if not any(
            alert.rule_id == expected.rule_id and alert.path.startswith(expected.path_prefix)
            for alert in alerts
        )
    ]


def is_temporary(error: OSError) -> bool:
    """A refused request (4xx) stays refused; a timeout or a server error can pass."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code >= HTTPStatus.INTERNAL_SERVER_ERROR
    return True


def wait_for_alerts(situation: Situation, password: str, since: datetime) -> list[Alert]:
    """Returns when every expected alert is there, or when the waiting time is over."""
    deadline = time.monotonic() + ALERT_WAIT_SECONDS
    while True:
        out_of_time = time.monotonic() > deadline
        try:
            alerts = fetch_alerts(password, situation.machine, since)
        except OSError as error:
            if out_of_time or not is_temporary(error):
                raise
        else:
            if out_of_time:
                return alerts
            if not missing_alerts(situation, alerts):
                time.sleep(ALERT_SETTLE_SECONDS)
                return fetch_alerts(password, situation.machine, since)
        time.sleep(ALERT_POLL_SECONDS)


def format_alerts(alerts: list[Alert]) -> str:
    counts = Counter((alert.level, alert.rule_id, alert.description) for alert in alerts)
    lines = [
        f"  {count:>3} x level {level:>2}, rule {rule}: {description}"
        for (level, rule, description), count in sorted(counts.items(), reverse=True)
    ]
    return "\n".join(lines) or "  none"


def create_alerts(name: str) -> tuple[list[Alert], list[ExpectedAlert]]:
    """Runs a situation and shows its alerts. Returns them, and the expected ones missing."""
    situation = SITUATIONS[name]
    password = read_indexer_password(WAZUH_FOLDER / ".env")

    started = datetime.now(UTC)
    sys.stdout.write(f"{name}: {situation.description}\n")
    situation.act(started.strftime("%m%d-%H%M%S"))
    alerts = wait_for_alerts(situation, password, started)
    sys.stdout.write(f"Alerts from {situation.machine}:\n{format_alerts(alerts)}\n")

    missing = missing_alerts(situation, alerts)
    for expected in missing:
        sys.stderr.write(f"Missing: rule {expected.rule_id} ({expected.meaning})\n")
    if missing:
        sys.stderr.write("Some alerts come at most once a minute. Wait a minute and try again.\n")
    return alerts, missing


def run(name: str) -> int:
    """Returns 1 when an expected alert is missing."""
    _alerts, missing = create_alerts(name)
    return 1 if missing else 0


def report_errors(action: Callable[[], int]) -> int:
    """Runs the action. A failure becomes advice on the error output and exit code 1."""
    try:
        return action()
    except FileNotFoundError as error:
        sys.stderr.write(f"Not found: {error.filename}. Run deploy/wazuh/setup.sh first.\n")
    except ValueError as error:
        sys.stderr.write(f"{error}\n")
    except subprocess.SubprocessError:
        sys.stderr.write(
            "A command on a lab machine failed. Check that the machines are running: "
            "docker compose --profile lab ps\n"
        )
    except OSError as error:
        sys.stderr.write(f"The indexer did not answer ({error}). Check that Wazuh is running.\n")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run one lab situation and show its alerts.")
    parser.add_argument("situation", choices=SITUATIONS)
    name = parser.parse_args().situation
    return report_errors(lambda: run(name))


if __name__ == "__main__":
    sys.exit(main())
