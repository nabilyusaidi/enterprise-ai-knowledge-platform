import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]
LAB_FOLDER = ROOT / "deploy" / "wazuh" / "lab"
SAMPLES_FOLDER = ROOT / "samples" / "wazuh" / "alerts"
SAMPLE_FILES = sorted(SAMPLES_FOLDER.glob("*.json"))


def load_script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, LAB_FOLDER / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # save_samples imports run_situation by this name.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lab = load_script("run_situation")
saver = load_script("save_samples")


def load(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


def login_alert(**changes: object) -> dict[str, object]:
    return {
        "id": "1.1",
        "agent": {"name": "db-01", "ip": "10.77.38.12"},
        "manager": {"name": "wazuh.manager"},
        "data": {"srcip": "10.77.38.66", "dstuser": "maria"},
        "full_log": "Failed password for maria from 10.77.38.66 port 4242 ssh2",
        **changes,
    }


def test_every_situation_has_a_sample_file() -> None:
    assert {path.stem for path in SAMPLE_FILES} == set(lab.SITUATIONS)


def test_a_new_run_covers_every_situation() -> None:
    assert sorted(saver.SITUATION_ORDER) == sorted(lab.SITUATIONS)


@pytest.mark.parametrize("path", SAMPLE_FILES, ids=lambda path: path.stem)
def test_sample_file_loads_with_the_expected_alerts(path: Path) -> None:
    situation = lab.SITUATIONS[path.stem]
    alerts = load(path)

    parsed = lab.parse_alerts({"hits": {"hits": [{"_source": alert} for alert in alerts]}})

    assert lab.missing_alerts(situation, parsed) == []
    assert {alert["agent"]["name"] for alert in alerts} == {situation.machine}
    assert [alert.time for alert in parsed] == sorted(alert.time for alert in parsed)


@pytest.mark.parametrize("path", SAMPLE_FILES, ids=lambda path: path.stem)
def test_sample_file_is_clean(path: Path) -> None:
    alerts = load(path)

    assert [problem for alert in alerts for problem in saver.find_problems(alert, ())] == []
    assert not any(real in path.read_text(encoding="utf-8") for real in saver.REPLACEMENTS)


def test_alert_ids_are_unique_across_files() -> None:
    ids = [alert["id"] for path in SAMPLE_FILES for alert in load(path)]

    assert len(ids) == len(set(ids))


def test_replaces_an_address_in_the_fields_and_in_the_log_line() -> None:
    original = login_alert()

    cleaned = saver.clean(original, ())

    assert cleaned["data"]["srcip"] == "203.0.113.66"
    assert cleaned["full_log"] == "Failed password for maria from 203.0.113.66 port 4242 ssh2"
    assert original == login_alert()


def test_replaces_an_address_at_the_end_of_a_sentence() -> None:
    alert = login_alert(full_log="Refused 10.77.38.66.")

    assert saver.clean(alert, ())["full_log"] == "Refused 203.0.113.66."


def test_leaves_an_address_that_only_starts_like_a_replaced_one() -> None:
    alert = login_alert(full_log="from 10.77.38.6")

    assert saver.clean(alert, ())["full_log"] == "from 10.77.38.6"


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"full_log": "from 8.8.8.8 port 1"}, "unknown address 8.8.8.8"),
        ({"full_log": "Refused 8.8.8.8."}, "unknown address 8.8.8.8"),
        ({"data": {"srcip": "2001:db8::1"}}, "data.srcip"),
        ({"agent": {"name": "home-pc"}}, "agent.name"),
        ({"manager": {"name": "home-pc"}}, "manager.name"),
        ({"data": {"srcuser": "someone"}}, "data.srcuser"),
        ({"data": {"dstuser": "someone"}}, "data.dstuser"),
    ],
)
def test_refuses_a_value_the_lab_did_not_invent(changes: dict[str, object], problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        saver.clean(login_alert(**changes), ())


def test_refuses_a_password_without_showing_it() -> None:
    secret = "not-a-real-password"  # noqa: S105 - invented for this test

    with pytest.raises(ValueError, match="a lab password") as error:
        saver.clean(login_alert(full_log=f"typed {secret}"), (secret,))

    assert secret not in str(error.value)


@pytest.mark.parametrize("content", ["maria:$y$j9T$salt$hash:1::", "-----BEGIN PRIVATE KEY-----"])
def test_refuses_secret_content_from_a_changed_file(content: str) -> None:
    with pytest.raises(ValueError, match="a password hash or a private key"):
        saver.clean(login_alert(syscheck={"diff": content}), ())


def test_reads_every_generated_password(tmp_path: Path) -> None:
    (tmp_path / "local").mkdir()
    (tmp_path / ".env").write_text("NAME=wazuh\nA='first-long-password'\n", encoding="utf-8")
    (tmp_path / "local/authd.pass").write_text("second-long-password\n", encoding="utf-8")

    assert saver.read_secrets(tmp_path) == ("first-long-password", "second-long-password")


@pytest.fixture
def samples_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "alerts"
    monkeypatch.setattr(saver, "SAMPLES_FOLDER", folder)
    monkeypatch.setattr(saver, "read_secrets", lambda _folder: ())
    return folder


def found_alert(**changes: object) -> object:
    return lab.Alert("", "5760", 5, "", "", source=login_alert(**changes))


def test_saves_one_file_for_each_situation(
    samples_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(saver, "create_alerts", lambda _name: ([found_alert()], []))

    assert saver.save_all() == 0
    assert {path.stem for path in samples_folder.iterdir()} == set(lab.SITUATIONS)
    assert load(samples_folder / "new-user.json")[0]["data"]["srcip"] == "203.0.113.66"


def test_saves_nothing_when_the_last_situation_misses_an_alert(
    samples_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    last = saver.SITUATION_ORDER[-1]
    missing = list(lab.SITUATIONS[last].expected_alerts)
    monkeypatch.setattr(
        saver, "create_alerts", lambda name: ([found_alert()], missing if name == last else [])
    )

    assert saver.save_all() == 1
    assert not samples_folder.exists()


def test_saves_nothing_when_the_last_situation_has_an_unknown_address(
    samples_folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    last = saver.SITUATION_ORDER[-1]
    refused = found_alert(full_log="from 8.8.8.8")
    monkeypatch.setattr(
        saver, "create_alerts", lambda name: ([refused if name == last else found_alert()], [])
    )

    with pytest.raises(ValueError, match="Nothing saved"):
        saver.save_all()
    assert not samples_folder.exists()


def test_says_when_the_samples_cannot_be_written(
    samples_folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    samples_folder.write_text("a file where the folder should be", encoding="utf-8")

    assert saver.write_samples({"new-user": []}) == 1
    assert "Could not write the samples" in capsys.readouterr().err
