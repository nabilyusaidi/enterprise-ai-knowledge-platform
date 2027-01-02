"""Makes the test alerts from the hand-written cases, with a temporary Wazuh server.

Usage: uv run python deploy/wazuh/test-alerts/make_alerts.py

    (nothing)         makes and saves all cases
    --part building   makes and saves only the cases of one part
    --check           only reads the cases
    --case b01        shows one case

Each machine of a case gets its own container, without a network, which is removed afterwards.
The lab is not used. Nothing is saved unless every case succeeds.
"""

import argparse
import json
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterator, Mapping
from concurrent.futures import FIRST_EXCEPTION, Future, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from plan_steps import AUTH_LOG, DPKG_LOG, SECOND_US, Plan, Step, file_mode, plan_case
from read_cases import (
    PARTS,
    Case,
    Machine,
    hide_closed,
    read_cases,
    read_machines,
    unknown_addresses,
)

FOLDER = Path(__file__).resolve().parent
CASES_FOLDER = FOLDER.parents[2] / "samples" / "wazuh" / "test-alerts"
IMAGE = "wazuh/wazuh-manager:4.14.12"
CONTAINER_PYTHON = "/var/ossec/framework/python/bin/python3"
NAME_PREFIX = "ekp-test-alerts-"
SERVERS_AT_ONCE = 4
START_SECONDS = 180
RESTART_SECONDS = 90
REMOVE_SECONDS = 60
MARKER = "ekp-marker"
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
# What Docker answers when there is nothing left to remove.
ALREADY_GONE = ("No such container", "is already in progress")
# How old the files on a machine are when a case begins.
FILE_AGE = timedelta(days=9, seconds=1234)
# The ids of two servers must differ, also when an alert came at the same moment.
ID_STEP = 1_000_000
FILE_TIMES = re.compile(r"(Old modification time was: ')(\d+)(', now it is ')(\d+)(')")

type Alert = dict[str, object]


class HalfSavedError(RuntimeError):
    """The old alerts could not be put back."""


@dataclass(frozen=True)
class CaseAlerts:
    alerts: tuple[Alert, ...]
    ids_by_label: Mapping[str, tuple[str, ...]]
    start_id: str


@dataclass
class Servers:
    """Starts the temporary containers, and knows which ones must still be removed."""

    names: set[str] = field(default_factory=set)
    stopped: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def play(self, plan: Plan) -> Mapping[str, object]:
        name = f"{NAME_PREFIX}{uuid.uuid4().hex[:12]}"
        with self.lock:
            if self.stopped.is_set():
                raise RuntimeError("stopped")
            self.names.add(name)
        try:
            return _run_container(name, plan)
        finally:
            remove(name)
            with self.lock:
                self.names.discard(name)

    def stop(self) -> None:
        """Removes every container that is there now. Safe to call again."""
        with self.lock:
            self.stopped.set()
            names = tuple(self.names)
        for name in names:
            remove(name)


def remove(name: str) -> None:
    """Removes a container with its own volumes. A container that is already gone is fine."""
    try:
        result = subprocess.run(  # noqa: S603 - only containers with the name of this run
            ["docker", "rm", "--force", "--volumes", name],  # noqa: S607
            check=False,
            capture_output=True,
            text=True,
            timeout=REMOVE_SECONDS,
            # Ctrl+C reaches every program of the terminal, and must not stop the removal.
            start_new_session=True,
        )
    except subprocess.TimeoutExpired:
        problem = f"no answer within {REMOVE_SECONDS} s"
    else:
        if not result.returncode or any(text in result.stderr for text in ALREADY_GONE):
            return
        problem = result.stderr.strip()[-300:]
    sys.stderr.write(
        f"Could not remove the container {name}: {problem}\nRun: docker rm -f -v {name}\n"
    )


def _run_container(name: str, plan: Plan) -> Mapping[str, object]:
    options = ["--rm", "--init", "--interactive", "--network", "none", "--memory", "2g"]
    options += ["--pids-limit", "512", "--security-opt", "no-new-privileges"]
    program = (FOLDER / "replay.py").read_text(encoding="utf-8")
    duration = sum(segment[-1][0] for segment in plan.segments) / SECOND_US
    result = subprocess.run(  # noqa: S603 - fixed program, run in a container of this script only
        [  # noqa: S607
            *("docker", "run", *options, "--name", name, "--hostname", plan.machine),
            *("--entrypoint", CONTAINER_PYTHON, IMAGE, "-c", program),
        ],
        input=json.dumps(to_message(plan)),
        text=True,
        capture_output=True,
        timeout=START_SECONDS + duration + RESTART_SECONDS * len(plan.segments),
        check=False,
        start_new_session=True,
    )
    if result.returncode:
        reason = result.stderr.strip()[-600:]
        raise RuntimeError(f"the temporary server failed ({result.returncode}): {reason}")
    return json.loads(result.stdout)


def to_message(plan: Plan) -> Mapping[str, object]:
    """Returns the plan in the form that replay.py reads."""
    changed = {s.path for segment in plan.segments for _, s in segment if s.how != "log"}
    return {
        "settings": (FOLDER / "manager.conf").read_text(encoding="utf-8"),
        "file_age": int(FILE_AGE.total_seconds()),
        # Wazuh could miss a file that is added right after its folder, so the folders come first.
        "folders": sorted({str(Path(path).parent) for path in changed | plan.files.keys()}),
        "files": [
            {"path": path, "text": text, "mode": file_mode(path)}
            for path, text in plan.files.items()
        ],
        "known_sudo": plan.known_sudo,
        "segments": [
            [
                {
                    "offset_us": offset,
                    "path": step.path,
                    "text": step.text,
                    "how": step.how,
                    "mode": file_mode(step.path),
                }
                for offset, step in segment
            ]
            for segment in plan.segments
        ],
    }


def check_answer(answer: object, plan: Plan) -> None:
    """Refuses an answer of the server that misses something this script reads."""
    begins = answer.get("begins") if isinstance(answer, dict) else None
    if not isinstance(begins, list) or len(begins) != len(plan.segments):
        raise ValueError("the answer of the server has the wrong number of begins")
    if not all(isinstance(value, int) for value in (answer.get("prepared"), *begins)):
        raise ValueError("the answer of the server has a wrong time")
    for number, alert in enumerate(answer.get("alerts", []), start=1):
        if missing := sorted(_missing(alert)):
            raise ValueError(f"alert {number} of the server misses {', '.join(missing)}")


def _missing(alert: Alert) -> set[str]:
    names = ("timestamp", "id", "location", "full_log")
    missing = {name for name in names if not isinstance(alert.get(name), str)}
    parts = {"rule": ("id", "description")}
    if alert.get("location") == "syscheck":
        parts["syscheck"] = ("path", "event")
    for part, fields in parts.items():
        values = alert.get(part)
        if not isinstance(values, dict):
            missing.add(part)
        else:
            missing |= {f"{part}.{name}" for name in fields if name not in values}
    return missing


def check_lines(case: Case, plans: list[Plan]) -> None:
    """Refuses a log line that two events share, because its alert would fit both."""
    for plan in plans:
        owners: dict[str, int] = {}
        for _, step in (item for segment in plan.segments for item in segment):
            if step.how == "log" and owners.setdefault(step.text, step.event) != step.event:
                raise ValueError(
                    f"case {case.id}: two events write the same log line. "
                    f"Put a second or more between them: {step.text}"
                )


@dataclass(frozen=True)
class Timeline:
    """Finds the step behind an alert, and how far its real time is from the invented one."""

    case: Case
    by_line: Mapping[str, tuple[int, Step]]
    # For each path the real times of its changes in order, and the changes.
    by_path: Mapping[str, tuple[tuple[int, ...], tuple[tuple[int, Step], ...]]]
    # The same for each path and what Wazuh calls the change: added, modified or deleted.
    by_change: Mapping[tuple[str, str], tuple[tuple[int, ...], tuple[tuple[int, Step], ...]]]
    ignored_lines: frozenset[str]
    prepared: int

    def find(self, alert: Alert) -> tuple[int, Step] | None:
        """Returns the shift in seconds and the step, or None for an alert of our own marker."""
        text = str(alert["full_log"])
        if MARKER in text or text in self.ignored_lines:
            return None
        if alert["location"] in (AUTH_LOG, DPKG_LOG) and text in self.by_line:
            return self.by_line[text]
        if alert["location"] == "syscheck":
            change = (alert["syscheck"]["path"], alert["syscheck"]["event"])
            time = datetime.fromisoformat(alert["timestamp"])
            # Wazuh cuts the time to milliseconds.
            found = _latest(self.by_change.get(change), _to_us(time) + 999)
            if found:
                return found
        raise ValueError(f"unexpected alert, rule {alert['rule']['id']}: {text[:120]!r}")

    def file_time(self, path: str, real: int) -> int:
        """Moves the time of a file, which can be older than the case."""
        if real < self.prepared:
            return real + _to_us(self.case.begins) // SECOND_US - self.prepared
        # File times have no parts of a second, so the change may have come later in that second.
        # The clock for file times can also be a few milliseconds behind.
        found = _latest(self.by_path.get(path), (real + 1) * SECOND_US + 10_000)
        if found is None:
            raise ValueError(f"unknown time of {path}")
        return real + found[0]


def _latest(
    changes: tuple[tuple[int, ...], tuple[tuple[int, Step], ...]] | None, time_us: int
) -> tuple[int, Step] | None:
    """Returns the last change that was made before this time."""
    times, found = changes or ((), ())
    position = bisect_right(times, time_us)
    return found[position - 1] if position else None


def read_timeline(case: Case, plan: Plan, result: Mapping[str, object]) -> Timeline:
    by_line = {}
    by_path: dict[str, list[tuple[int, tuple[int, Step]]]] = defaultdict(list)
    by_change: dict[tuple[str, str], list[tuple[int, tuple[int, Step]]]] = defaultdict(list)
    present = set(plan.files)
    for begin, segment in zip(result["begins"], plan.segments, strict=True):
        for offset, step in segment:
            real_us = begin * SECOND_US + offset
            shift = (_to_us(case.begins) + step.at_us - real_us) // SECOND_US
            if step.how == "log":
                by_line[step.text] = (shift, step)
            else:
                change = "modified" if step.path in present else "added"
                if step.how == "delete":
                    change = "deleted"
                    present.discard(step.path)
                else:
                    present.add(step.path)
                by_path[step.path].append((real_us, (shift, step)))
                by_change[step.path, change].append((real_us, (shift, step)))
    return Timeline(
        case=case,
        by_line=by_line,
        by_path={path: _split(found) for path, found in by_path.items()},
        by_change={change: _split(found) for change, found in by_change.items()},
        ignored_lines=frozenset(plan.known_sudo),
        prepared=result["prepared"],
    )


def _split(
    found: list[tuple[int, tuple[int, Step]]],
) -> tuple[tuple[int, ...], tuple[tuple[int, Step], ...]]:
    return tuple(time for time, _ in found), tuple(change for _, change in found)


def move_alert(
    alert: Alert, shift: int, timeline: Timeline, machine: Machine, id_offset: int
) -> Alert:
    """Returns the alert with the times of the case and the names of its machine."""
    time = datetime.fromisoformat(alert["timestamp"]).astimezone(UTC) + timedelta(seconds=shift)
    text = f"{time:%Y-%m-%dT%H:%M:%S}.{time.microsecond // 1000:03}"
    position = int(alert["id"].partition(".")[2]) + id_offset
    moved = alert | {
        "timestamp": f"{text}+0000",
        "@timestamp": f"{text}Z",
        "id": f"{int(time.timestamp())}.{position}",
        "agent": {"id": machine.agent_id, "ip": machine.address, "name": machine.name},
        "manager": {"name": "wazuh.manager"},
        "input": {"type": "log"},
    }
    if "syscheck" not in alert:
        return moved
    file = alert["syscheck"]

    def move(real: int) -> int:
        return timeline.file_time(file["path"], real)

    times = {
        name: f"{datetime.fromtimestamp(move(_file_seconds(file[name])), UTC):%Y-%m-%dT%H:%M:%S}"
        for name in ("mtime_before", "mtime_after")
        if name in file
    }
    log = FILE_TIMES.sub(
        lambda m: f"{m[1]}{move(int(m[2]))}{m[3]}{move(int(m[4]))}{m[5]}", alert["full_log"]
    )
    return moved | {"syscheck": file | times, "full_log": log}


def collect(
    case: Case, plans: list[Plan], results: list[Mapping[str, object]], machines: Mapping
) -> CaseAlerts:
    """Turns what the servers returned into the alerts of the case."""
    try:
        return _collect(case, plans, results, machines)
    except ValueError as error:
        raise ValueError(f"case {case.id}: {error}") from None


def _collect(
    case: Case,
    plans: list[Plan],
    results: list[Mapping[str, object]],
    machines: Mapping[str, Machine],
) -> CaseAlerts:
    found = []
    for number, (plan, result) in enumerate(zip(plans, results, strict=True)):
        timeline = read_timeline(case, plan, result)
        for alert in result["alerts"]:
            match = timeline.find(alert)
            if match is not None:
                shift, step = match
                machine = machines[plan.machine]
                moved = move_alert(alert, shift, timeline, machine, number * ID_STEP)
                found.append((moved, case.events[step.event].label))
    found.sort(key=lambda item: (item[0]["timestamp"], int(item[0]["id"].partition(".")[2])))
    for alert, _ in found:
        if unknown := unknown_addresses(json.dumps(alert, ensure_ascii=False)):
            raise ValueError(f"unknown address {unknown[0]} in an alert")
    ids_by_label = defaultdict(list)
    for alert, label in found:
        if label:
            ids_by_label[label].append(alert["id"])
    if silent := sorted({e.label for e in case.events if e.label} - ids_by_label.keys()):
        raise ValueError(f"no alert for the label {', '.join(silent)}")
    starts = [
        alert["id"]
        for alert, label in found
        if label == case.start and case.start_rule in (None, alert["rule"]["id"])
    ]
    if not starts:
        raise ValueError(f"the start {case.start!r} has no alert of rule {case.start_rule}")
    return CaseAlerts(
        alerts=tuple(alert for alert, _ in found),
        ids_by_label={label: tuple(ids) for label, ids in sorted(ids_by_label.items())},
        start_id=starts[0],
    )


def read_plans(cases: list[Case], asked: str | None = None) -> dict[str, list[Plan]]:
    plans = {}
    for case in cases:
        with hide_closed(case.part, asked, case.id):
            plans[case.id] = plan_case(case)
            check_lines(case, plans[case.id])
    return plans


def make_all(
    cases: list[Case],
    machines: Mapping[str, Machine],
    servers: Servers,
    asked: str | None = None,
) -> dict[str, CaseAlerts]:
    """Makes the alerts of every case, a few servers at a time. The first failure ends it.

    An error in a closed part stays vague, unless the part is `asked`.
    """
    plans = read_plans(cases, asked)
    jobs: dict[str, list[Future]] = {case.id: [] for case in cases}
    waiting = []
    with ThreadPoolExecutor(SERVERS_AT_ONCE) as pool:
        try:
            # A stop in the middle of this could leave a job that nobody waits for.
            with _no_interruption():
                for case in cases:
                    for plan in plans[case.id]:
                        job = pool.submit(_play_one, case, plan, servers, asked)
                        waiting.append(job)
                        jobs[case.id].append(job)
            done, _ = wait(waiting, return_when=FIRST_EXCEPTION)
            for job in done:
                job.result()
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            _remove_all(waiting, servers)
            raise
        made = {}
        for case in cases:
            results = [job.result() for job in jobs[case.id]]
            with hide_closed(case.part, asked, case.id):
                made[case.id] = collect(case, plans[case.id], results, machines)
    ids = [alert["id"] for case in made.values() for alert in case.alerts]
    if len(ids) != len(set(ids)):
        raise ValueError("two alerts have the same id. Give the cases different times")
    return made


def _remove_all(jobs: list[Future], servers: Servers) -> None:
    """Removes the containers until every job has ended.

    A container that was just being created is not there yet the first time.
    """
    with _no_interruption():
        servers.stop()
        # wait() never counts a job as done that was cancelled before it began.
        while not all(job.done() for job in jobs):
            time.sleep(1)
            servers.stop()


@contextmanager
def _no_interruption() -> Iterator[None]:
    """Ignores a second stop request, which would leave containers behind."""
    previous = [signal.signal(number, signal.SIG_IGN) for number in STOP_SIGNALS]
    try:
        yield
    finally:
        for number, handler in zip(STOP_SIGNALS, previous, strict=True):
            signal.signal(number, handler)


def _play_one(case: Case, plan: Plan, servers: Servers, asked: str | None) -> Mapping[str, object]:
    with hide_closed(case.part, asked, case.id):
        try:
            result = servers.play(plan)
            check_answer(result, plan)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError(f"case {case.id}: {error}") from None
    sys.stdout.write(f"{case.id}: {plan.machine} is done\n")
    return result


def check_saved_ids(made: Mapping[str, CaseAlerts], folder: Path, part: str) -> None:
    """Refuses an alert of this part whose id a saved alert of another part has."""
    new = {alert["id"] for case in made.values() for alert in case.alerts}
    for other in PARTS:
        if other != part and not new.isdisjoint(_saved_ids(folder, other)):
            # No id, because it holds the time of a case that may be closed.
            raise ValueError(
                f"an alert of {part} has the same id as a saved alert of {other}. "
                "Give the cases different times"
            )


def _saved_ids(folder: Path, part: str) -> set[str]:
    """Returns nothing for a part without alerts, such as a new one."""
    ids = set()
    for path in (folder / part / "alerts").glob("*.json"):
        try:
            alerts = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(alerts, list) or not alerts:
                raise ValueError("not a list of alerts")
            ids |= {alert["id"] for alert in alerts}
        except ValueError, TypeError, KeyError:
            raise ValueError(f"the saved alerts of {part} cannot be read") from None
    return ids


def save(cases: list[Case], made: Mapping[str, CaseAlerts], folder: Path) -> None:
    """Replaces the alerts of each part that has a case here, and leaves the other parts alone.

    Everything is written before anything is replaced.
    """
    run = uuid.uuid4().hex[:8]
    ready = []
    try:
        for part in dict.fromkeys(case.part for case in cases):
            members = [case for case in cases if case.part == part]
            alerts, index, evidence = (
                folder / part / f"{name}.{run}.new" for name in ("alerts", "index", "evidence")
            )
            ready.append((alerts, folder / part / "alerts"))
            ready.append((index, folder / part / "index.json"))
            ready.append((evidence, folder / part / "evidence.json"))
            alerts.mkdir()
            for case in members:
                _write_json(alerts / f"{case.id}.json", made[case.id].alerts)
            # Whoever is tested gets the index, and never the evidence.
            _write_json(
                index,
                {c.id: {"kind": c.kind, "start_alert_id": made[c.id].start_id} for c in members},
            )
            _write_json(evidence, {case.id: made[case.id].ids_by_label for case in members})
        with _no_interruption():
            _swap(ready, run)
            count = sum(len(case.alerts) for case in made.values())
            sys.stdout.write(f"Saved {count} alerts of {len(cases)} cases in {folder}\n")
    finally:
        for new, _ in ready:
            _delete(new)


def _swap(ready: list[tuple[Path, Path]], run: str) -> None:
    """Puts the new files in place of the old ones: all of them, or none."""
    moved: list[tuple[Path, Path]] = []
    try:
        for new, final in ready:
            old = final.with_name(f"{final.name}.{run}.old")
            if final.exists():
                final.replace(old)
            moved.append((old, final))
            new.replace(final)
    except OSError as error:
        _put_back(moved, error)
        raise
    for old, _ in moved:
        try:
            _delete(old)
        except OSError as error:
            sys.stderr.write(f"Could not delete the older alerts in {old}: {error}\n")


def _put_back(moved: list[tuple[Path, Path]], cause: OSError) -> None:
    left = []
    for old, final in reversed(moved):
        try:
            _delete(final)
            if old.exists():
                old.replace(final)
        except OSError:
            left.append(str(old))
    if left:
        raise HalfSavedError(
            f"{cause}\nThe older alerts could not be put back. They are in: {', '.join(left)}"
        )


def _delete(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _write_json(path: Path, content: object) -> None:
    text = json.dumps(content, indent=2, sort_keys=True, ensure_ascii=False)
    path.write_text(f"{text}\n", encoding="utf-8")


def describe(made: CaseAlerts) -> str:
    labels = {id_: label for label, ids in made.ids_by_label.items() for id_ in ids}
    lines = []
    for alert in made.alerts:
        mark = "*" if alert["id"] == made.start_id else " "
        file = alert.get("syscheck", {}).get("path", "")
        lines.append(
            f"{mark} {alert['timestamp'][:23]} {alert['agent']['name']} {alert['rule']['id']:>5} "
            f"{alert['rule']['description']} {file} [{labels.get(alert['id'], '')}]"
        )
    return "\n".join(lines) + "\n* is the alert that starts the investigation\n"


def run(arguments: argparse.Namespace, folder: Path, servers: Servers) -> int:
    machines = read_machines(folder / "assets.csv")
    asked = arguments.part
    cases = [case for case in read_cases(folder, asked) if asked in (None, case.part)]
    if arguments.case:
        cases = [case for case in cases if case.id == arguments.case]
        if not cases:
            place = f" in {asked}" if asked else ""
            raise ValueError(f"there is no case {arguments.case}{place}")
    if arguments.check:
        read_plans(cases, asked)
        sys.stdout.write(f"{len(cases)} cases are correct\n")
        return 0
    made = make_all(cases, machines, servers, asked)
    if arguments.case:
        sys.stdout.write(describe(made[arguments.case]))
        return 0
    if asked:
        check_saved_ids(made, folder, asked)
    save(cases, made, folder)
    return 0


def _file_seconds(text: str) -> int:
    return int(datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp())


def _to_us(time: datetime) -> int:
    return (time - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(microseconds=1)


def _interrupt(_signal: int, _frame: object) -> None:
    # From here on the program only cleans up, and a second request must not cut that short.
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def main() -> int:
    parser = argparse.ArgumentParser(description="Make the test alerts from the written cases.")
    parser.add_argument("--case", help="show the alerts of one case, without saving")
    parser.add_argument("--part", choices=PARTS, help="only the cases of this part")
    parser.add_argument("--check", action="store_true", help="only read the cases")
    parser.add_argument("--folder", type=Path, default=CASES_FOLDER, help="where the cases are")
    arguments = parser.parse_args()
    # A plain stop request must remove the containers too, and a shell can start a background
    # program with Ctrl+C switched off.
    for number in STOP_SIGNALS:
        # nohup ignores SIGHUP on purpose, so that the run goes on without its terminal.
        if number != signal.SIGHUP or signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, _interrupt)
    servers = Servers()
    try:
        return run(arguments, arguments.folder, servers)
    except KeyboardInterrupt:
        sys.stderr.write("Stopped. Nothing saved, unless a line above says so.\n")
        return 130
    except HalfSavedError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    except (OSError, ValueError, RuntimeError) as error:
        sys.stderr.write(f"{error}\nNothing saved.\n")
        return 1
    finally:
        servers.stop()


if __name__ == "__main__":
    sys.exit(main())
