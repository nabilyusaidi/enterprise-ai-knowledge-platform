import ast
import importlib
import json
import os
import signal
import subprocess
import sys
import threading
import tomllib
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

SCRIPT_FOLDER = Path(__file__).parents[1] / "deploy" / "wazuh" / "test-alerts"
SAMPLE_ALERTS = Path(__file__).parents[1] / "samples" / "wazuh" / "alerts"

sys.path.insert(0, str(SCRIPT_FOLDER))
try:
    reader = importlib.import_module("read_cases")
    planner = importlib.import_module("plan_steps")
    maker = importlib.import_module("make_alerts")
    replay = importlib.import_module("replay")
finally:
    sys.path.remove(str(SCRIPT_FOLDER))

SECOND = 1_000_000
ASSETS = """type,name,address,importance,description
machine,mail-01,10.20.30.11,high,Mail server
machine,files-02,10.20.30.12,medium,File server
machine,wazuh.manager,,high,Receives the events
account,tomas,,high,Administrator
"""
GUESSED = """
[[case]]
id = "b01"
kind = "failed-then-success"
machine = "mail-01"
begins = 2026-11-03T08:10:00Z
verdict = "real"
reason = "Example."
start = "in"
events = [
  { at = 0, do = "failed-sign-ins", account = "ines", from = "192.0.2.7", count = 2, label = "s" },
  { at = 9, do = "sign-in", account = "ines", from = "192.0.2.7", label = "in" },
]
must_find = [ { fact = "The failures came first.", labels = ["s"] } ]
"""
CHANGED = """
[[case]]
id = "k01"
kind = "changed-file"
machine = "files-02"
begins = 2026-11-05T02:00:00Z
verdict = "noise"
reason = "Example."
start = "ssh"
events = [
  { at = 0, do = "command", account = "tomas", command = "/usr/bin/vi /etc/ssh/sshd_config" },
  { at = 7200, do = "file", path = "/etc/crontab", action = "append", text = "#", label = "ssh" },
]
"""
CHANGED_AGAIN = (
    CHANGED.replace("k01", "n01")
    .replace("2026-11-05", "2026-11-06")
    .replace("/etc/crontab", "/etc/sudoers")
)
MACHINES = {
    "mail-01": reader.Machine("mail-01", "10.20.30.11", "001"),
    "files-02": reader.Machine("files-02", "10.20.30.12", "002"),
}


def table(*events: Mapping[str, object], **changes: object) -> dict[str, object]:
    return {
        "id": "b01",
        "kind": "failed-logins",
        "machine": "mail-01",
        "begins": datetime(2026, 11, 3, 8, 10, tzinfo=UTC),
        "verdict": "noise",
        "reason": "Example.",
        "start": "s",
        "events": list(events) or [failures()],
        **changes,
    }


def failures(**changes: object) -> dict[str, object]:
    event = {"at": 0, "do": "failed-sign-ins", "account": "ines", "from": "198.51.100.7"}
    return event | {"label": "s"} | changes


def sign_in(at: float, **changes: object) -> dict[str, object]:
    return {"at": at, "do": "sign-in", "account": "ines", "from": "198.51.100.7"} | changes


def file_event(action: str, path: str = "/etc/crontab", **texts: object) -> dict[str, object]:
    return {"at": 5, "do": "file", "path": path, "action": action, "label": "s"} | texts


def read(*events: Mapping[str, object], **changes: object) -> object:
    return reader.read_case(table(*events, **changes), "building", MACHINES)


def plan(*events: Mapping[str, object], **changes: object) -> object:
    (only,) = planner.plan_case(read(*events, **changes))
    return only


def lines(found: object) -> list[str]:
    return [step.text for part in found.segments for _, step in part if step.how == "log"]


@pytest.fixture
def cases_folder(tmp_path: Path) -> Path:
    (tmp_path / "assets.csv").write_text(ASSETS, encoding="utf-8")
    texts = {"building": GUESSED, "kept-aside": CHANGED, "kept-aside-2": CHANGED_AGAIN}
    for part, text in texts.items():
        (tmp_path / part).mkdir()
        (tmp_path / part / "cases.toml").write_text(text, encoding="utf-8")
    return tmp_path


class FakeServers:
    """Answers like the temporary server, with one alert for each step."""

    def __init__(self, change: Callable[[dict], dict] = lambda alert: alert) -> None:
        self.change = change
        self.stops = 0

    def play(self, found: object) -> dict[str, object]:
        prepared = 1_800_000_000
        begins = [prepared + 100 * (n + 1) for n in range(len(found.segments))]
        alerts = [
            self.change(self._alert(begin + offset / SECOND, step, position))
            for begin, segment in zip(begins, found.segments, strict=True)
            for position, (offset, step) in enumerate(segment)
        ]
        return {"prepared": prepared, "begins": begins, "alerts": alerts}

    def stop(self) -> None:
        self.stops += 1

    def _alert(self, real: float, step: object, position: int) -> dict[str, object]:
        time = datetime.fromtimestamp(real, UTC) + timedelta(milliseconds=700)
        alert = {
            "timestamp": f"{time:%Y-%m-%dT%H:%M:%S}.{time.microsecond // 1000:03}+0000",
            "id": f"{int(real)}.{position}",
            "agent": {"id": "000", "name": "x"},
            "manager": {"name": "x"},
            "rule": {"id": "550", "description": "Example"},
            "full_log": step.text,
            "location": step.path,
        }
        if step.how == "log":
            return alert
        old, new = 1_800_000_000 - 1000, int(real)
        event = "deleted" if step.how == "delete" else "modified"
        return alert | {
            "location": "syscheck",
            "full_log": f"Old modification time was: '{old}', now it is '{new}'\n",
            "syscheck": {
                "path": step.path,
                "event": event,
                "mtime_before": f"{datetime.fromtimestamp(old, UTC):%Y-%m-%dT%H:%M:%S}",
                "mtime_after": f"{datetime.fromtimestamp(new, UTC):%Y-%m-%dT%H:%M:%S}",
            },
        }


def make(folder: Path, servers: FakeServers, asked: str | None = None) -> tuple[list, dict]:
    cases = reader.read_cases(folder)
    machines = reader.read_machines(folder / "assets.csv")
    return cases, maker.make_all(cases, machines, servers, asked)


def test_reads_every_part_and_the_machines(cases_folder: Path) -> None:
    cases = reader.read_cases(cases_folder)

    assert [(case.id, case.part) for case in cases] == [
        ("b01", "building"),
        ("k01", "kept-aside"),
        ("n01", "kept-aside-2"),
    ]
    assert reader.read_machines(cases_folder / "assets.csv") == MACHINES


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"verdict": "maybe"}, "verdict must be one of"),
        ({"kind": "other"}, "kind must be one of"),
        ({"start": "x"}, "no event has the start label 'x'"),
        ({"begins": datetime(2026, 11, 3)}, "time zone"),  # noqa: DTZ001 - the mistake to refuse
        ({"extra": 1}, "unknown: extra"),
        ({"must_find": [{"fact": "f", "labels": ["x"]}]}, "must_find names a label"),
        ({"files": [{"path": "/tmp/x", "text": ""}]}, "under /etc"),  # noqa: S108
        ({"files": [{"path": "/etc/../x", "text": ""}]}, "under /etc"),
    ],
)
def test_refuses_a_bad_case_and_names_it(changes: dict[str, object], problem: str) -> None:
    with pytest.raises(ValueError, match=f"case b01: .*{problem}"):
        read(**changes)


@pytest.mark.parametrize(
    ("event", "problem"),
    [
        (failures(**{"from": "8.8.8.8"}), "unknown address 8.8.8.8"),
        (failures(**{"from": "::1"}), "unknown address"),
        (failures(count=0), "count must be"),
        (failures(count=True), "count has the wrong type"),
        (failures(every=-1), "0 (or more|to)"),
        (failures(at="0"), "at must be"),
        (failures(account="a\nb"), "control character"),
        (failures(machine="other"), "machine 'other'"),
        (failures(typo=1), "unknown: typo"),
        (sign_in(0, method="magic"), "method must be one of"),
        ({"at": 0, "do": "dance"}, "do must be one of"),
        (file_event("replace", old="x"), "replace needs new and old"),
        (file_event("add", path="/etc/x", text="connect 8.8.8.8"), "unknown address 8.8.8.8"),
        (
            {"at": 0, "do": "software", "action": "upgrade", "package": "x", "version": "2"},
            "needs old_version",
        ),
    ],
)
def test_refuses_a_bad_event_and_names_it(event: dict[str, object], problem: str) -> None:
    with pytest.raises(ValueError, match=f"case b01: event 1: .*{problem}"):
        read(event)


def test_refuses_the_same_id_in_two_parts(cases_folder: Path) -> None:
    path = cases_folder / "kept-aside" / "cases.toml"
    path.write_text(CHANGED.replace("k01", "b01"), encoding="utf-8")

    with pytest.raises(ValueError, match="more than once: b01"):
        reader.read_cases(cases_folder)


@pytest.mark.parametrize(
    ("event", "problem"),
    [
        (file_event("replace", old="root", new="x"), "exactly once"),
        (file_event("replace", old="not there", new="x"), "exactly once"),
        (file_event("add", text="x"), "already there"),
        (file_event("append", path="/etc/none", text="x"), "is not there"),
        (file_event("delete", path="/etc/none"), "is not there"),
    ],
)
def test_refuses_a_file_change_that_cannot_be_made(event: dict, problem: str) -> None:
    with pytest.raises(ValueError, match=f"case b01: event at 5 .file.: .*{problem}"):
        plan(event)


def test_file_changes_build_on_each_other() -> None:
    found = plan(
        file_event("replace", "/etc/ssh/sshd_config", old="Login no", new="Login yes"),
        file_event("replace", "/etc/ssh/sshd_config", old="Login yes", new="Login no") | {"at": 9},
    )

    last = found.segments[-1][-1][1]
    assert last.text == found.files["/etc/ssh/sshd_config"]


def test_log_lines_look_like_those_of_a_lab_machine() -> None:
    found = plan(failures(), failures(at=2, exists=False), sign_in(9), account_event(20))
    texts = lines(found)

    start = "2026-11-03T08:10:00.002000+00:00 mail-01 sshd["
    assert texts[0].startswith(start)
    assert texts[0].endswith("ruser= rhost=198.51.100.7  user=ines")
    assert "Failed password for ines from 198.51.100.7 port" in texts[1]
    assert "Invalid user ines from 198.51.100.7 port" in texts[2]
    assert texts[3].endswith("rhost=198.51.100.7 ")
    assert "Failed password for invalid user ines from" in texts[4]
    assert "Accepted password for ines from 198.51.100.7 port" in texts[5]
    assert texts[6].endswith("session opened for user ines(uid=1002) by ines(uid=0)")
    assert "new group: name=hana, GID=1010" in texts[7]
    assert "new user: name=hana, UID=1010, GID=1010, home=/home/hana, shell=/bin/bash," in texts[8]
    assert texts[9].endswith("session closed for user ines")


def account_event(at: float) -> dict[str, object]:
    ids = {"uid": 1010, "gid": 1010, "home": "/home/hana", "shell": "/bin/bash"}
    return {"at": at, "do": "new-account", "name": "hana", "label": "s", **ids}


def test_a_new_account_changes_the_account_files() -> None:
    (segment,) = plan(account_event(0)).segments
    changed = {step.path: step.text for _, step in segment if step.how == "replace"}

    assert changed["/etc/passwd"].endswith("\nhana:x:1010:1010::/home/hana:/bin/bash\n")
    assert changed["/etc/passwd"].removeprefix(changed["/etc/passwd-"]).startswith("hana:")
    assert {"/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/subuid"} <= changed.keys()


def test_only_known_administrators_used_sudo_before() -> None:
    events = [
        {"at": 0, "do": "command", "account": name, "command": "/usr/bin/id", "label": "s"}
        for name in ("tomas", "lena")
    ]

    known = plan(*events, new_administrators=["lena"]).known_sudo

    assert len(known) == 1
    assert "tomas : PWD=/ ; USER=root ;" in known[0]


def test_a_burst_and_the_sign_in_after_it_keep_their_real_pauses() -> None:
    (segment,) = plan(failures(count=10, every=0.5), sign_in(200, lasts=0)).segments

    times = {step.at_us: offset for offset, step in segment}
    assert times[200 * SECOND] - times[2_000] == 200 * SECOND - 2_000


def test_slow_failures_each_start_with_an_empty_memory() -> None:
    assert len(plan(failures(count=4, every=250)).segments) == 4


@pytest.mark.parametrize(("pause", "segments"), [(239, 1), (241, 2)])
def test_memory_ends_after_the_longest_time_wazuh_looks_back(pause: int, segments: int) -> None:
    assert len(plan(failures(), sign_in(pause + 1.6)).segments) == segments


def test_a_new_account_is_judged_by_the_sign_in_after_failures() -> None:
    events = [failures(), sign_in(200), account_event(490) | {"label": "a"}]

    assert len(plan(*events).segments) == 1
    assert len(plan(failures(), account_event(490)).segments) == 2


def test_other_pauses_are_shortened_by_whole_seconds() -> None:
    (segment,) = plan(sign_in(0.25, lasts=7200, label="s")).segments

    offsets = [offset for offset, _ in segment]
    assert offsets[-1] - offsets[0] < 5 * SECOND
    assert all((offset - step.at_us) % SECOND == 0 for offset, step in segment)


def test_moves_the_alerts_to_the_time_and_machine_of_the_case(cases_folder: Path) -> None:
    _, made = make(cases_folder, FakeServers())
    alert = made["k01"].alerts[-1]

    assert alert["timestamp"] == "2026-11-05T04:00:00.700+0000"
    assert alert["@timestamp"] == "2026-11-05T04:00:00.700Z"
    assert alert["id"].startswith(f"{int(datetime(2026, 11, 5, 4, tzinfo=UTC).timestamp())}.")
    assert alert["agent"] == {"id": "002", "ip": "10.20.30.12", "name": "files-02"}
    assert alert["manager"] == {"name": "wazuh.manager"}
    assert alert["syscheck"]["mtime_after"] == "2026-11-05T04:00:00"
    assert alert["syscheck"]["mtime_before"] == "2026-11-05T01:43:20"
    before, after = (
        int(datetime.fromisoformat(f"{alert['syscheck'][name]}+00:00").timestamp())
        for name in ("mtime_before", "mtime_after")
    )
    assert alert["full_log"] == f"Old modification time was: '{before}', now it is '{after}'\n"


def test_a_label_covers_all_alerts_of_its_event(cases_folder: Path) -> None:
    _, made = make(cases_folder, FakeServers())

    assert len(made["b01"].ids_by_label["s"]) == 4
    assert made["b01"].start_id == made["b01"].ids_by_label["in"][0]


def test_saves_every_part_without_a_verdict_in_the_index(cases_folder: Path) -> None:
    cases, made = make(cases_folder, FakeServers())
    (cases_folder / "building" / "alerts").mkdir()
    (cases_folder / "building" / "alerts" / "old.json").write_text("[]", encoding="utf-8")

    maker.save(cases, made, cases_folder)

    building = cases_folder / "building"
    assert {path.name for path in building.iterdir()} == {
        "cases.toml",
        "alerts",
        "index.json",
        "evidence.json",
    }
    assert [path.name for path in (building / "alerts").iterdir()] == ["b01.json"]
    index = json.loads((building / "index.json").read_text(encoding="utf-8"))
    assert index["b01"].keys() == {"kind", "start_alert_id"}
    alerts = json.loads((building / "alerts" / "b01.json").read_text(encoding="utf-8"))
    assert index["b01"]["start_alert_id"] in {alert["id"] for alert in alerts}


def run(folder: Path, servers: FakeServers) -> int:
    arguments = maker.argparse.Namespace(case=None, part=None, check=False)
    return maker.run(arguments, folder, servers)


def fail_on_the_changed_file(alert: dict) -> dict:
    # Only in case k01, because the cases end in any order.
    if alert["location"] == "syscheck" and alert["syscheck"]["path"] == "/etc/crontab":
        raise subprocess.TimeoutExpired("docker", 1)
    return alert


def add_an_unknown_line(alert: dict) -> dict:
    return alert | {"full_log": "a line that no case wrote"}


def add_an_unknown_address(alert: dict) -> dict:
    return alert | {"previous_output": "from 8.8.8.8"}


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (fail_on_the_changed_file, "case k01"),
        (add_an_unknown_line, "case b01: unexpected alert"),
        (add_an_unknown_address, "case b01: unknown address 8.8.8.8"),
    ],
)
def test_saves_nothing_when_one_case_fails(
    cases_folder: Path, change: Callable[[dict], dict], problem: str
) -> None:
    with pytest.raises((ValueError, RuntimeError), match=problem):
        run(cases_folder, FakeServers(change))

    assert {path.name for path in cases_folder.rglob("*") if path.is_file()} == {
        "assets.csv",
        "cases.toml",
    }


def test_removes_every_container_when_a_case_fails(cases_folder: Path) -> None:
    servers = FakeServers(fail_on_the_changed_file)

    with pytest.raises((ValueError, RuntimeError)):
        run(cases_folder, servers)

    assert servers.stops >= 1


def test_refuses_a_label_or_start_without_an_alert(cases_folder: Path) -> None:
    path = cases_folder / "building" / "cases.toml"
    path.write_text(GUESSED.replace('"in"\ne', '"in"\nstart_rule = "40112"\ne'), encoding="utf-8")

    with pytest.raises(ValueError, match="case b01: the start 'in' has no alert of rule 40112"):
        make(cases_folder, FakeServers())


def test_check_reads_the_cases_without_a_server(
    cases_folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = maker.argparse.Namespace(case=None, part=None, check=True)

    assert maker.run(arguments, cases_folder, FakeServers(add_an_unknown_line)) == 0
    assert "3 cases are correct" in capsys.readouterr().out


def test_a_stopped_run_starts_no_new_container() -> None:
    servers = maker.Servers()
    servers.stop()

    with pytest.raises(RuntimeError, match="stopped"):
        servers.play(plan(failures()))


def test_the_program_in_the_container_runs_on_its_older_python() -> None:
    source = (SCRIPT_FOLDER / "replay.py").read_text(encoding="utf-8")

    ast.parse(source, feature_version=(3, 10))


def many_cases(folder: Path, count: int) -> None:
    texts = [GUESSED.replace('"b01"', f'"b{n:02}"') for n in range(1, count + 1)]
    path = folder / "building" / "cases.toml"
    path.write_text("".join(texts), encoding="utf-8")


def test_a_failure_ends_the_run_while_other_cases_still_wait(cases_folder: Path) -> None:
    many_cases(cases_folder, maker.SERVERS_AT_ONCE * 3)
    cases = reader.read_cases(cases_folder)
    machines = reader.read_machines(cases_folder / "assets.csv")

    class FailingServers(FakeServers):
        def play(self, _found: object) -> dict[str, object]:
            raise RuntimeError("broken")

        def stop(self) -> None:
            super().stop()
            assert self.stops < 5, "still waiting for jobs that never started"

    with pytest.raises(RuntimeError, match="broken"):
        maker.make_all(cases, machines, FailingServers())


def saved_files(folder: Path) -> dict[str, str]:
    return {
        str(path.relative_to(folder)): path.read_text(encoding="utf-8")
        for path in folder.rglob("*")
        if path.is_file() and path.name not in {"assets.csv", "cases.toml"}
    }


@pytest.fixture
def saved_folder(cases_folder: Path) -> Path:
    """A folder with the alerts of an earlier run."""
    for part in reader.PARTS:
        (cases_folder / part / "alerts").mkdir()
        alerts = json.dumps([{"id": f"1.{part}"}])
        (cases_folder / part / "alerts" / "old.json").write_text(alerts, encoding="utf-8")
        (cases_folder / part / "index.json").write_text("old", encoding="utf-8")
        (cases_folder / part / "evidence.json").write_text("old", encoding="utf-8")
    return cases_folder


def on_replace(monkeypatch: pytest.MonkeyPatch, number: int, act: Callable[[], None]) -> None:
    """Acts just before the replacement with this number."""
    real, calls = Path.replace, []

    def replace(self: Path, target: Path) -> Path:
        calls.append(target)
        if len(calls) == number:
            act()
        return real(self, target)

    monkeypatch.setattr(Path, "replace", replace)


@pytest.mark.parametrize("number", range(1, 19))
def test_a_failed_save_puts_the_old_alerts_back(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    cases, made = make(saved_folder, FakeServers())
    before = saved_files(saved_folder)

    def fail() -> None:
        raise OSError("disk full")

    on_replace(monkeypatch, number, fail)
    with pytest.raises(OSError, match="disk full"):
        maker.save(cases, made, saved_folder)

    assert saved_files(saved_folder) == before


@pytest.mark.parametrize("number", range(1, 19))
def test_a_stop_request_does_not_cut_a_save_in_half(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    cases, made = make(saved_folder, FakeServers())
    on_replace(monkeypatch, number, lambda: signal.raise_signal(signal.SIGINT))

    maker.save(cases, made, saved_folder)

    assert saved_files(saved_folder).keys() == {
        "building/alerts/b01.json",
        "building/index.json",
        "building/evidence.json",
        "kept-aside/alerts/k01.json",
        "kept-aside/index.json",
        "kept-aside/evidence.json",
        "kept-aside-2/alerts/n01.json",
        "kept-aside-2/index.json",
        "kept-aside-2/evidence.json",
    }


def start(
    monkeypatch: pytest.MonkeyPatch, folder: Path, servers: Callable[[], object], *options: str
) -> int:
    """Runs the script as the command line does."""
    monkeypatch.setattr(maker, "Servers", servers)
    monkeypatch.setattr(sys, "argv", ["make_alerts.py", *options, "--folder", str(folder)])
    with keep_signals():
        return maker.main()


def others(files: Mapping[str, str]) -> dict[str, str]:
    return {name: text for name, text in files.items() if not name.startswith("kept-aside-2/")}


def test_one_part_keeps_the_alerts_of_the_others(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    before = saved_files(saved_folder)

    assert start(monkeypatch, saved_folder, FakeServers, "--part", "kept-aside-2") == 0

    after = saved_files(saved_folder)
    assert others(after) == others(before)
    assert after.keys() - others(after).keys() == {
        "kept-aside-2/alerts/n01.json",
        "kept-aside-2/index.json",
        "kept-aside-2/evidence.json",
    }
    assert json.loads(after["kept-aside-2/index.json"]).keys() == {"n01"}
    output = capsys.readouterr().out
    assert "n01: files-02 is done" in output
    assert "b01" not in output
    assert "of 1 cases" in output


def test_one_part_changes_nothing_when_a_case_fails(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = saved_files(saved_folder)

    def servers() -> FakeServers:
        return FakeServers(add_an_unknown_line)

    assert start(monkeypatch, saved_folder, servers, "--part", "kept-aside-2") == 1
    assert saved_files(saved_folder) == before


@pytest.mark.parametrize("number", range(1, 7))
def test_one_part_changes_nothing_when_the_save_fails(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    before = saved_files(saved_folder)

    def fail() -> None:
        raise OSError("disk full")

    on_replace(monkeypatch, number, fail)

    assert start(monkeypatch, saved_folder, FakeServers, "--part", "kept-aside-2") == 1
    assert saved_files(saved_folder) == before


def test_one_part_changes_nothing_after_a_stop_while_the_servers_run(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = saved_files(saved_folder)
    stopped = threading.Event()

    class WaitingServers(FakeServers):
        def play(self, _found: object) -> dict[str, object]:
            # A request is ignored while the jobs are handed out, so it is sent again.
            for _ in range(100):
                if stopped.wait(0.1):
                    break
                os.kill(os.getpid(), signal.SIGINT)
            raise RuntimeError("stopped")

        def stop(self) -> None:
            stopped.set()

    assert start(monkeypatch, saved_folder, WaitingServers, "--part", "kept-aside-2") == 130
    assert saved_files(saved_folder) == before


@pytest.mark.parametrize("number", range(1, 7))
def test_one_part_keeps_the_others_after_a_stop_during_the_save(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    """The save is finished first, and only in the named part."""
    before = saved_files(saved_folder)
    on_replace(monkeypatch, number, lambda: signal.raise_signal(signal.SIGINT))

    assert start(monkeypatch, saved_folder, FakeServers, "--part", "kept-aside-2") == 0

    after = saved_files(saved_folder)
    assert others(after) == others(before)
    assert after.keys() - others(after).keys() == {
        "kept-aside-2/alerts/n01.json",
        "kept-aside-2/index.json",
        "kept-aside-2/evidence.json",
    }


@pytest.mark.parametrize(
    ("part", "other"), [("building", "kept-aside-2"), ("kept-aside-2", "building")]
)
def test_one_part_refuses_an_alert_id_that_another_part_has(
    saved_folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    part: str,
    other: str,
) -> None:
    _, made = make(saved_folder, FakeServers())
    case_id = {"building": "b01", "kept-aside-2": "n01"}[part]
    used = made[case_id].alerts[0]["id"]
    saved = saved_folder / other / "alerts" / "old.json"
    saved.write_text(json.dumps([{"id": "1.1"}, {"id": used}]), encoding="utf-8")
    before = saved_files(saved_folder)

    assert start(monkeypatch, saved_folder, FakeServers, "--part", part) == 1

    message = capsys.readouterr().err
    assert f"an alert of {part} has the same id as a saved alert of {other}" in message
    assert used not in message
    assert "n01" not in message
    assert saved_files(saved_folder) == before


@pytest.mark.parametrize(
    "text", ["{", "[1]", "[{}]", "1", "{}", "[]", '[{"id": ["hidden-name"]}]']
)
def test_one_part_refuses_saved_alerts_that_cannot_be_compared(
    saved_folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    text: str,
) -> None:
    path = saved_folder / "kept-aside-2" / "alerts" / "old.json"
    path.write_text(text, encoding="utf-8")

    assert start(monkeypatch, saved_folder, FakeServers, "--part", "building") == 1

    message = capsys.readouterr().err
    assert "the saved alerts of kept-aside-2 cannot be read" in message
    assert "hidden-name" not in message


# What is wrong with the closed case, and a part of the message that would tell about it.
DAMAGES = {
    "address": ('account = "tomas"', 'account = "8.8.8.8"', "8.8.8.8"),
    "name": ('machine = "files-02"', 'machine = "hidden-name"', "hidden-name"),
    "plan": ('action = "append", text = "#"', 'action = "add", text = "#"', "/etc/sudoers"),
    "file": ("[[case]]", "hidden-name = 1\n[[case]]", "hidden-name"),
    "syntax": ("[[case]]", "hidden = 1\nhidden = 2\n[[case]]", "line 3"),
}


def damage(folder: Path, name: str) -> str:
    old, new, secret = DAMAGES[name]
    path = folder / "kept-aside-2" / "cases.toml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    return secret


@pytest.mark.parametrize(
    "options", [(), ("--part", "building"), ("--case", "b01"), ("--case", "n01")], ids=str
)
@pytest.mark.parametrize("name", DAMAGES)
def test_an_error_in_a_closed_part_tells_nothing_about_the_case(
    cases_folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: tuple[str, ...],
    name: str,
) -> None:
    secret = damage(cases_folder, name)
    # A plan is made only for the cases that were asked for.
    fails = name != "plan" or "b01" not in options and "building" not in options

    assert start(monkeypatch, cases_folder, FakeServers, "--check", *options) == int(fails)

    message = capsys.readouterr().err
    assert secret not in message
    if fails:
        assert "kept-aside-2" in message
        assert "--part kept-aside-2" in message
        assert ("case n01" in message) == (name not in {"file", "syntax"})


@pytest.mark.parametrize("name", DAMAGES)
def test_an_error_in_the_closed_part_that_was_asked_for_says_what_is_wrong(
    cases_folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> None:
    secret = damage(cases_folder, name)

    assert start(monkeypatch, cases_folder, FakeServers, "--check", "--part", "kept-aside-2") == 1
    assert secret in capsys.readouterr().err


def fail_with_a_name(alert: dict) -> dict:
    if "hidden-name" in str(alert["full_log"]):
        raise subprocess.SubprocessError("hidden-name")
    return alert


def add_a_hidden_line(alert: dict) -> dict:
    if "hidden-name" in str(alert["full_log"]):
        return alert | {"full_log": "a line with hidden-name"}
    return alert


@pytest.mark.parametrize("change", [fail_with_a_name, add_a_hidden_line])
@pytest.mark.parametrize("is_asked", [False, True])
def test_an_error_while_a_closed_case_is_made_tells_nothing_about_it(
    cases_folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[dict], dict],
    is_asked: bool,
) -> None:
    path = cases_folder / "kept-aside-2" / "cases.toml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("/usr/bin/vi", "/usr/bin/hidden-name"), encoding="utf-8")
    options = ("--part", "kept-aside-2") if is_asked else ()

    assert start(monkeypatch, cases_folder, lambda: FakeServers(change), *options) == 1

    message = capsys.readouterr().err
    assert "case n01" in message
    assert ("hidden-name" in message) == is_asked


def test_a_closed_case_with_a_telling_id_is_not_named(cases_folder: Path) -> None:
    path = cases_folder / "kept-aside-2" / "cases.toml"
    text = CHANGED_AGAIN.replace("n01", "hidden-name")
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="a case without a number in kept-aside-2") as caught:
        reader.read_cases(cases_folder)

    assert "hidden-name" not in str(caught.value)


def test_refuses_a_part_that_does_not_exist(
    cases_folder: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = ["make_alerts.py", "--part", "kept-aside-3", "--folder", str(cases_folder)]
    monkeypatch.setattr(sys, "argv", arguments)

    with pytest.raises(SystemExit):
        maker.main()

    assert "invalid choice: 'kept-aside-3'" in capsys.readouterr().err


def test_refuses_a_case_of_another_part(cases_folder: Path) -> None:
    arguments = maker.argparse.Namespace(case="b01", part="kept-aside-2", check=True)

    with pytest.raises(ValueError, match="there is no case b01 in kept-aside-2"):
        maker.run(arguments, cases_folder, FakeServers())


def test_says_so_when_the_old_alerts_cannot_be_put_back(
    saved_folder: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real, calls = Path.replace, []

    def replace(self: Path, target: Path) -> Path:
        calls.append(target)
        if len(calls) >= 4:
            raise OSError("disk full")
        return real(self, target)

    monkeypatch.setattr(maker, "Servers", FakeServers)
    monkeypatch.setattr(sys, "argv", ["make_alerts.py", "--folder", str(saved_folder)])
    monkeypatch.setattr(Path, "replace", replace)

    with keep_signals():
        assert maker.main() == 1

    message = capsys.readouterr().err
    assert "Nothing saved" not in message
    assert ".old" in message


class keep_signals:  # noqa: N801 - reads as a function
    """main() sets handlers that must not stay for the other tests."""

    numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def __enter__(self) -> None:
        self.before = [signal.getsignal(number) for number in self.numbers]

    def __exit__(self, *_error: object) -> None:
        for number, handler in zip(self.numbers, self.before, strict=True):
            signal.signal(number, handler)


@pytest.mark.parametrize("number", keep_signals.numbers)
def test_every_stop_request_removes_the_containers(
    cases_folder: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    number: signal.Signals,
) -> None:
    many_cases(cases_folder, maker.SERVERS_AT_ONCE * 3)
    stopped = threading.Event()
    ended_by_stop = []

    class SlowServers(FakeServers):
        def play(self, _found: object) -> dict[str, object]:
            # Requests are ignored for the moment in which the jobs are handed out.
            if not stopped.wait(0.2):
                os.kill(os.getpid(), number)
            ended_by_stop.append(stopped.wait(2))
            raise RuntimeError("stopped")

        def stop(self) -> None:
            super().stop()
            if self.stops == 1:
                # A second request during the removal must not cut it short.
                os.kill(os.getpid(), number)
            stopped.set()

    monkeypatch.setattr(maker, "Servers", SlowServers)
    monkeypatch.setattr(sys, "argv", ["make_alerts.py", "--folder", str(cases_folder)])

    with keep_signals():
        assert maker.main() == 130

    assert ended_by_stop
    assert all(ended_by_stop)
    assert "Nothing saved" in capsys.readouterr().err


def test_a_run_under_nohup_goes_on_without_its_terminal(
    cases_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["make_alerts.py", "--check", "--folder", str(cases_folder)])

    with keep_signals():
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        assert maker.main() == 0
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN


@pytest.mark.parametrize(
    ("reason", "reported"),
    [
        ("Error response from daemon: No such container: x", False),
        ("Error response from daemon: removal of container x is already in progress", False),
        ("Cannot connect to the Docker daemon", True),
    ],
)
def test_reports_a_container_that_could_not_be_removed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reason: str,
    reported: bool,
) -> None:
    result = subprocess.CompletedProcess([], 1, stdout="", stderr=reason)
    monkeypatch.setattr(maker.subprocess, "run", lambda *_args, **_options: result)

    maker.remove("ekp-test-alerts-x")

    assert ("docker rm -f -v ekp-test-alerts-x" in capsys.readouterr().err) is reported


@pytest.mark.parametrize("missing", ["rule", "full_log", "location", "timestamp", "id"])
def test_an_incomplete_answer_of_the_server_names_the_case(
    cases_folder: Path, missing: str
) -> None:
    def leave_out(alert: dict) -> dict:
        # Only in one case, because the cases end in any order.
        if "mail-01" not in alert["full_log"]:
            return alert
        return {name: value for name, value in alert.items() if name != missing}

    with pytest.raises(RuntimeError, match=f"case b01: .*{missing}"):
        make(cases_folder, FakeServers(leave_out))


def test_a_late_file_alert_does_not_belong_to_another_kind_of_change(cases_folder: Path) -> None:
    def say_deleted(alert: dict) -> dict:
        if alert["location"] != "syscheck":
            return alert
        return alert | {"syscheck": alert["syscheck"] | {"event": "deleted"}}

    with pytest.raises(ValueError, match="case k01: unexpected alert"):
        make(cases_folder, FakeServers(say_deleted), asked="kept-aside")


def test_finds_the_change_of_the_same_kind() -> None:
    case = read(
        file_event("add", "/etc/x", text="a"),
        file_event("append", "/etc/x", text="b") | {"at": 9},
        file_event("delete", "/etc/x") | {"at": 13},
    )
    (only,) = planner.plan_case(case)
    result = FakeServers().play(only)
    timeline = maker.read_timeline(case, only, result)
    late = result["alerts"][-1]
    late_time = datetime.fromtimestamp(1_900_000_000, UTC).isoformat()

    events = [
        timeline.find(
            late | {"timestamp": late_time, "syscheck": {"path": "/etc/x", "event": event}}
        )[1].event
        for event in ("added", "modified", "deleted")
    ]

    assert events == [0, 1, 2]


def test_refuses_two_events_with_the_same_log_line() -> None:
    package = {"do": "software", "action": "install", "version": "1", "label": "s"}
    case = read(
        package | {"at": 1, "package": "nginx"},
        package | {"at": 1.5, "package": "curl"},
    )

    with pytest.raises(ValueError, match="case b01: .*same log line"):
        maker.check_lines(case, planner.plan_case(case))


def test_the_preparation_stops_at_the_first_failure() -> None:
    # This machine does not have the file that the script reads first.
    result = subprocess.run(  # noqa: S603 - the fixed script above
        ["/bin/bash", "-c", replay.PREPARE], check=False, capture_output=True, timeout=10
    )

    assert result.returncode != 0


def test_reads_the_alerts_of_both_days_after_midnight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, text in (("2026/Dec/ossec-alerts-31", "1"), ("2027/Jan/ossec-alerts-01", "2")):
        path = tmp_path / f"{name}.json"
        path.parent.mkdir(parents=True)
        path.write_text(f'{{"id": "{text}"}}\n{{"half', encoding="utf-8")
    os.link(path, tmp_path / "alerts.json")
    monkeypatch.setattr(replay, "ALERTS", tmp_path)

    assert [alert["id"] for alert in replay.read_alerts()] == ["1", "2"]


def test_the_linter_knows_the_older_python_of_the_container() -> None:
    settings = tomllib.loads(
        (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )
    versions = settings["tool"]["ruff"]["per-file-target-version"]

    assert versions["deploy/wazuh/test-alerts/replay.py"] == "py310"


def test_the_kinds_are_those_of_the_samples() -> None:
    assert set(reader.KINDS) == {path.stem for path in SAMPLE_ALERTS.glob("*.json")}


def test_the_lines_of_one_sign_in_stay_together() -> None:
    found = plan(failures(), sign_in(9, label="a", lasts=1), sign_in(1000, label="b", lasts=1))

    sign_ins = [
        {
            number
            for number, part in enumerate(found.segments)
            for _, step in part
            if step.event == e
        }
        for e in (1, 2)
    ]
    assert [len(numbers) for numbers in sign_ins] == [1, 1]


@pytest.mark.parametrize(
    "text",
    ["", 'checked_by = "x"', "[[cases]]", "[case]", "case = ['x']", "case = []"],
)
def test_refuses_a_file_without_cases(cases_folder: Path, text: str) -> None:
    (cases_folder / "building" / "cases.toml").write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="building/cases.toml: "):
        reader.read_cases(cases_folder)


@pytest.mark.parametrize(
    "changes",
    [
        {"events": ["x"]},
        {"must_find": "x"},
        {"files": [{"path": 1, "text": ""}]},
        {"events": [failures(at=float("inf"))]},
        {"events": [failures(), sign_in(1, lasts=float("nan"))]},
        {"events": [failures(every=100_000)]},
        {"events": [failures(account="")]},
        {"events": [failures(machine=["mail-01"])]},
        {"events": [file_event("add", "/etc//passwd", text="x")]},
        {"events": [account_event(0) | {"name": "a:b c"}]},
    ],
)
def test_refuses_a_wrong_shape_and_names_the_case(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="case b01: "):
        read(**changes)


def test_refuses_a_new_account_without_the_account_files() -> None:
    with pytest.raises(ValueError, match="/etc/passwd is not there"):
        plan(file_event("delete", "/etc/passwd"), account_event(9))


def test_uneven_attempts_keep_their_order_and_stay_the_same_in_every_run() -> None:
    event = failures(count=5, every=10, uneven=True)
    times = [step.at_us for part in plan(event).segments for _, step in part]
    pauses = {later - first for first, later in zip(times[::2], times[2::2], strict=False)}

    assert times == sorted(times)
    assert len(pauses) > 1
    assert times == [step.at_us for part in plan(event).segments for _, step in part]


def test_the_last_line_of_an_installation_can_come_later() -> None:
    event = {"at": 0, "do": "software", "action": "install", "package": "redis", "version": "7"}
    texts = lines(plan(event | {"label": "s", "lasts": 4}))

    assert texts[-1] == "2026-11-03 08:10:04 status installed redis:amd64 7"
    assert texts[-2].startswith("2026-11-03 08:10:00 ")
