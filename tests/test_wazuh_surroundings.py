from datetime import time
from pathlib import Path

import pytest
from wazuh_samples import SAMPLES_FOLDER

from knowledge_platform.core import ConnectorError
from knowledge_platform.packs.wazuh import read_surroundings
from knowledge_platform.packs.wazuh.surroundings import Hours, PlannedKind, Surroundings

SECRET = "hunter2"  # noqa: S105
HEADER = "type,name,address,importance,description,usual_sources,machines,administrator_on,hours\n"
ASSETS = f"""{HEADER}machine,web-01,10.0.0.1,high,a,,,,
machine,desk,10.0.0.2,low,b,,,,
account,ann,,high,c,desk,*,web-01,07:00-18:00
"""
TOP = 'networks = ["10.0.0.0/24"]\ntime_zone = "UTC"\n'
SCAN = (
    '[[planned]]\nname = "scan"\nkind = "unknown_names"\nsource = "desk"\nhours = "05:00-06:00"\n'
)


def read(folder: Path, assets: str = ASSETS, settings: str = TOP + SCAN) -> Surroundings:
    (folder / "assets.csv").write_text(assets, encoding="utf-8")
    (folder / "surroundings.toml").write_text(settings, encoding="utf-8")
    return read_surroundings(folder / "assets.csv", folder / "surroundings.toml")


def test_the_facts_of_the_test_alerts() -> None:
    folder = SAMPLES_FOLDER / "test-alerts"
    found = read_surroundings(folder / "assets.csv", folder / "surroundings.toml")

    kofi, backup, probe = (found.account(name) for name in ("kofi", "svc-backup", "svc-probe"))
    assert kofi.is_administrator_on("build-01")
    assert not kofi.is_administrator_on("files-02")
    assert kofi.hours is None
    assert (backup.usual_sources, backup.hours) == (
        {"backup-01"},
        Hours(start=time(2), end=time(3)),
    )
    assert probe.usual_sources == frozenset()
    assert found.account("tomas").uses("mail-01")
    assert found.machine_at("10.20.30.25") == "scan-01"
    assert not found.is_inside("203.0.113.19")
    scan, test, update = found.planned
    assert (scan.kind, scan.weekdays, scan.account) == (PlannedKind.UNKNOWN_NAMES, {0}, None)
    assert (test.weekdays, test.failures, test.machines) == ({3}, 10, {"mail-01"})
    assert (update.kind, update.weekdays) == (PlannedKind.SOFTWARE_UPDATE, frozenset())


def test_the_facts_of_the_lab() -> None:
    found = read_surroundings(SAMPLES_FOLDER / "assets.csv", SAMPLES_FOLDER / "surroundings.toml")

    assert found.account("maria").is_administrator_on("web-01")
    assert found.account("maria").usual_sources == frozenset()
    assert found.planned == ()


def test_a_list_without_the_facts_can_be_used(tmp_path: Path) -> None:
    found = read(tmp_path, "type,name,address,importance,description\naccount,ann,,high,c\n", TOP)

    assert found.account("ann").machines == frozenset()


@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        ("machine,desk,10.0.0.2", f"{SECRET},desk,", "row 2: type"),
        ("desk,*,", f"{SECRET},*,", "row 3: usual_sources"),
        ("desk,*,", "*,*,", "row 3: usual_sources"),
        ("desk,*,", f"desk,{SECRET},", "row 3: machines"),
        (",web-01,07:00", f",{SECRET},07:00", "row 3: administrator_on"),
        ("07:00-18:00", SECRET, "row 3: hours"),
        ("07:00-18:00", "18:00-07:00", "row 3: hours"),
        ("07:00-18:00", "07:00-24:00", "row 3: hours"),
        ("07:00-18:00", "7:00-18:00", "row 3: hours"),
        ("10.0.0.2", SECRET, "row 2: address"),
        ("10.0.0.2", "10.0.0.1", "same address"),
        ("10.0.0.2", "192.168.7.7", "none of the networks"),
        ("machine,desk,10.0.0.2", "machine,web-01,10.0.0.2", "same machine"),
        ("low,b,,,,", "low,b,desk,,,", "row 2: only an account"),
    ],
)
def test_a_wrong_asset_list_is_refused_without_its_content(
    tmp_path: Path, old: str, new: str, named: str
) -> None:
    assert ASSETS.count(old) == 1
    with pytest.raises(ConnectorError, match=named) as caught:
        read(tmp_path, assets=ASSETS.replace(old, new))

    _shows_no_content(caught.value, new)


@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        (TOP, f"networks = [{SECRET}", "not valid TOML"),
        (TOP, f'{TOP}{SECRET} = "x"\n', "unknown key"),
        ('"10.0.0.0/24"', f'"{SECRET}"', "networks"),
        ('["10.0.0.0/24"]', "[]", "networks"),
        ('["10.0.0.0/24"]', "[167772161]", "networks"),
        ('"UTC"', f'"{SECRET}"', "time_zone"),
        ('"UTC"', '"../UTC"', "time_zone"),
        ('"UTC"', "7", "time_zone"),
        ('time_zone = "UTC"\n', "", "time_zone"),
        ("[[planned]]", "[planned]", "planned must be a list"),
        ('"unknown_names"', f'"{SECRET}"', "planned 1: wrong or missing: kind"),
        ('"unknown_names"', '"sign_in_test"', "planned 1: lacks a key"),
        ('source = "desk"\n', "", "planned 1: lacks a key"),
        ('"desk"', f'"{SECRET}"', "planned 1: source"),
        ('"desk"', f'"desk"\naccount = "{SECRET}"', "planned 1: account"),
        ('"desk"', f'"desk"\nmachines = ["{SECRET}"]', "planned 1: machines"),
        ('"desk"', f'"desk"\nweekdays = ["{SECRET}"]', "planned 1: weekdays"),
        ('"desk"', '"desk"\nfailures = 0', "planned 1: wrong or missing: failures"),
        ('"desk"', f'"desk"\n{SECRET} = 1', "planned 1: has an unknown key"),
        ("05:00-06:00", SECRET, "planned 1: hours"),
        (SCAN, SCAN + SCAN, "same name twice"),
    ],
)
def test_a_wrong_settings_file_is_refused_without_its_content(
    tmp_path: Path, old: str, new: str, named: str
) -> None:
    settings = TOP + SCAN
    assert settings.count(old) == 1
    with pytest.raises(ConnectorError, match=named) as caught:
        read(tmp_path, settings=settings.replace(old, new))

    _shows_no_content(caught.value, SECRET)


def test_planned_work_from_a_machine_without_an_address_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConnectorError, match="planned 1: source has no address") as caught:
        read(tmp_path, assets=ASSETS.replace("10.0.0.2", ""))

    _shows_no_content(caught.value, "desk")


def test_a_link_is_refused(tmp_path: Path) -> None:
    read(tmp_path)
    link = tmp_path / "link.toml"
    link.symlink_to(tmp_path / "surroundings.toml")

    with pytest.raises(ConnectorError, match="cannot be read"):
        read_surroundings(tmp_path / "assets.csv", link)


def _shows_no_content(error: ConnectorError, content: str) -> None:
    assert content not in str(error)
    assert (error.__cause__, error.__context__) == (None, None)
