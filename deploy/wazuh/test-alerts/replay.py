"""Runs inside the temporary container: starts Wazuh, plays a plan and returns the alerts.

It reads the plan as JSON from the standard input and writes the result as JSON to the standard
output. It runs on the Python of the Wazuh image (3.10), without packages.
"""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

WAZUH = Path("/var/ossec")
ALERTS = WAZUH / "logs/alerts"
LOGS = ("/var/log/auth.log", "/var/log/dpkg.log")
MARKER = "ekp-marker"
# Without the parts for agents, the network and the API, the server is ready in seconds.
PROGRAMS = ("wazuh-db", "wazuh-analysisd", "wazuh-execd", "wazuh-syscheckd", "wazuh-logcollector")
# With several threads, two events in a row can be judged in the wrong order.
OPTIONS = """
analysisd.event_threads=1
analysisd.syscheck_threads=1
analysisd.rule_matching_threads=1
"""
# The image keeps its first data aside, for its usual start script.
PREPARE = """
set -euo pipefail
source /permanent_data.env
for folder in "${PERMANENT_DATA[@]}"; do
  if [ -d "/var/ossec/data_tmp/permanent$folder" ]; then
    cp -an "/var/ossec/data_tmp/permanent$folder/." "$folder"
  fi
done
for file in "${PERMANENT_DATA_EXCP[@]}"; do
  if [ -e "/var/ossec/data_tmp/exclusion/$file" ]; then
    mkdir -p "$(dirname "$file")"
    cp -p "/var/ossec/data_tmp/exclusion/$file" "$file"
  fi
done
"""
WAIT_SECONDS = 60
PROGRAM_SECONDS = 30


def start(program: str) -> None:
    subprocess.run(  # noqa: S603 - only the programs named above
        [str(WAZUH / "bin" / program)],
        check=True,
        timeout=PROGRAM_SECONDS,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def add_line(path: str, line: str) -> None:
    with open(path, "a", encoding="utf-8") as file:
        file.write(f"{line}\n")


def put_file(path: str, text: str, mode: int) -> None:
    """Puts a whole file in place at once, so that Wazuh never sees half of it."""
    new = Path("/tmp/new-file")  # noqa: S108 - nobody else uses this container
    new.write_text(text, encoding="utf-8")
    new.chmod(mode)
    new.replace(path)


def read_alerts() -> list[dict]:
    # At midnight Wazuh starts alerts.json again. The files with a date keep every day.
    alerts = []
    for path in sorted(ALERTS.glob("*/*/ossec-alerts-*.json"), key=lambda p: p.stat().st_mtime):
        # The last line may still be half written.
        lines = path.read_text(encoding="utf-8").split("\n")[:-1]
        alerts += [json.loads(line) for line in lines]
    return alerts


def wait_until_read(name: str) -> None:
    """Returns when an alert of each kind arrived for a new marker.

    Wazuh skips what was written before it was ready, so the marker is repeated.
    """
    deadline = time.monotonic() + WAIT_SECONDS
    attempt = 0
    while time.monotonic() < deadline:
        attempt += 1
        marker = f"{MARKER}-{name}-{attempt}"
        add_line(
            LOGS[0],
            f"2026-01-01T00:00:00+00:00 x sudo: {MARKER} : PWD=/ ; USER=root ; COMMAND={marker}",
        )
        add_line(LOGS[1], f"2026-01-01 00:00:00 remove {marker}:amd64 1 <none>")
        put_file(f"/etc/{marker}", "", 0o644)
        time.sleep(0.5)
        prefix = f"{MARKER}-{name}-"
        found = {alert["location"] for alert in read_alerts() if prefix in alert["full_log"]}
        if found >= {"syscheck", *LOGS}:
            return
    raise TimeoutError(f"Wazuh did not read the marker {name!r} within {WAIT_SECONDS} s")


def forget_everything(name: str) -> None:
    """Restarts the part that judges the events, which keeps its counts in memory only."""
    pids = subprocess.run(
        ["/usr/bin/pgrep", "--exact", "wazuh-analysisd"],
        capture_output=True,
        text=True,
        timeout=PROGRAM_SECONDS,
        check=True,
    ).stdout.split()
    for pid in pids:
        os.kill(int(pid), signal.SIGTERM)
    deadline = time.monotonic() + PROGRAM_SECONDS
    while any(Path("/proc", pid).exists() for pid in pids):
        if time.monotonic() > deadline:
            raise TimeoutError("wazuh-analysisd did not stop")
        time.sleep(0.1)
    start("wazuh-analysisd")
    wait_until_read(name)


def prepare(plan: dict) -> int:
    """Sets up the machine as it is before the case. Returns the time of the file dates."""
    subprocess.run(  # noqa: S603 - the fixed script above
        ["/bin/bash", "-c", PREPARE],
        check=True,
        timeout=PROGRAM_SECONDS,
        stdout=subprocess.DEVNULL,
    )
    (WAZUH / "etc/ossec.conf").write_text(plan["settings"], encoding="utf-8")
    with open(WAZUH / "etc/local_internal_options.conf", "a", encoding="utf-8") as file:
        file.write(OPTIONS)
    now = int(time.time())
    for folder in plan["folders"]:
        Path(folder).mkdir(parents=True, exist_ok=True)
    for item in plan["files"]:
        put_file(item["path"], item["text"], item["mode"])
        os.utime(item["path"], (now - plan["file_age"],) * 2)
    for path in LOGS:
        Path(path).write_text("", encoding="utf-8")
    return now


def apply(step: dict) -> None:
    if step["how"] == "log":
        add_line(step["path"], step["text"])
    elif step["how"] == "append":
        with open(step["path"], "a", encoding="utf-8") as file:
            file.write(step["text"])
    elif step["how"] == "delete":
        os.remove(step["path"])
    else:
        put_file(step["path"], step["text"], step["mode"])


def play(segment: list[dict]) -> int:
    """Applies each step at its time. Returns the whole second at which the segment began."""
    begin = int(time.time()) + 2
    for step in segment:
        time.sleep(max(begin + step["offset_us"] / 1_000_000 - time.time(), 0))
        apply(step)
    return begin


def main() -> None:
    plan = json.load(sys.stdin)
    prepared = prepare(plan)
    for program in PROGRAMS:
        start(program)
    wait_until_read("ready")
    for line in plan["known_sudo"]:
        add_line(LOGS[0], line)
    begins = []
    for number, segment in enumerate(plan["segments"]):
        if number:
            forget_everything(f"empty-{number}")
        begins.append(play(segment))
        wait_until_read(f"done-{number}")
    json.dump({"prepared": prepared, "begins": begins, "alerts": read_alerts()}, sys.stdout)


if __name__ == "__main__":
    main()
