import shutil
import subprocess
from pathlib import Path

SETUP_SCRIPT = Path(__file__).parents[1] / "deploy" / "wazuh" / "setup.sh"
SETUP_TIMEOUT_SECONDS = 10
# Docker is left out on purpose: if a safety stop is missing, the script fails on its first
# Docker command instead of starting containers.
ALLOWED_COMMANDS = ("bash", "dirname", "id")


def run_setup(folder: Path) -> subprocess.CompletedProcess[str]:
    script = shutil.copy(SETUP_SCRIPT, folder)
    commands = folder / "bin"
    commands.mkdir()
    for name in ALLOWED_COMMANDS:
        command = shutil.which(name)
        assert command is not None
        (commands / name).symlink_to(command)
    return subprocess.run(  # noqa: S603 - runs only the script in this repository
        [str(script)],
        capture_output=True,
        text=True,
        timeout=SETUP_TIMEOUT_SECONDS,
        check=False,
        env={"PATH": str(commands)},
    )


def test_keeps_existing_passwords(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("WAZUH_INDEXER_PASSWORD=existing\n", encoding="utf-8")

    result = run_setup(tmp_path)

    assert result.returncode == 1
    assert "already exists" in result.stderr
    assert env_file.read_text(encoding="utf-8") == "WAZUH_INDEXER_PASSWORD=existing\n"
    assert not (tmp_path / "local").exists()


def test_stops_when_an_earlier_setup_did_not_finish(tmp_path: Path) -> None:
    (tmp_path / "local").mkdir()

    result = run_setup(tmp_path)

    assert result.returncode == 1
    assert "did not finish" in result.stderr
    assert not (tmp_path / ".env").exists()
