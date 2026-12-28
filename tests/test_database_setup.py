import shutil
import subprocess
from pathlib import Path

import pytest

DEPLOY_FOLDER = Path(__file__).parents[1] / "deploy" / "platform"
SETUP_TIMEOUT_SECONDS = 10
PRIVATE_FILE = 0o600
# These stand in for Docker. The script only asks it which volumes exist.
NO_VOLUMES = "exit 0"
OLD_VOLUME = "echo knowledge-platform_database-data"
NOT_RUNNING = "exit 1"


def run_setup(
    folder: Path, *, docker: str = NO_VOLUMES, **environment: str
) -> subprocess.CompletedProcess[str]:
    script = shutil.copy(DEPLOY_FOLDER / "setup.sh", folder)
    commands = folder / "bin"
    commands.mkdir()
    for name in ("bash", "cat", "dirname", "grep", "mktemp", "mv", "openssl", "rm"):
        command = shutil.which(name)
        assert command is not None
        (commands / name).symlink_to(command)
    fake_docker = commands / "docker"
    fake_docker.write_text(f"#!/usr/bin/env bash\n{docker}\n", encoding="utf-8")
    fake_docker.chmod(0o700)
    return subprocess.run(  # noqa: S603 - runs only the script in this repository
        [str(script)],
        capture_output=True,
        text=True,
        timeout=SETUP_TIMEOUT_SECONDS,
        check=False,
        env={"PATH": str(commands), **environment},
    )


def read_settings(file: Path) -> dict[str, str]:
    lines = file.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_writes_three_different_passwords_to_a_private_file(tmp_path: Path) -> None:
    result = run_setup(tmp_path)

    assert result.returncode == 0, result.stderr
    settings = read_settings(tmp_path / ".env")
    passwords = {value for name, value in settings.items() if name.endswith("_PASSWORD")}
    assert len(passwords) == 3
    assert all(len(password) == 48 for password in passwords)
    assert not any(password in result.stdout + result.stderr for password in passwords)
    assert (tmp_path / ".env").stat().st_mode & 0o777 == PRIVATE_FILE
    assert settings.keys() == read_settings(DEPLOY_FOLDER / ".env.example").keys()


def test_uses_another_port_when_asked(tmp_path: Path) -> None:
    run_setup(tmp_path, DATABASE_PORT="6000")

    assert read_settings(tmp_path / ".env")["DATABASE_PORT"] == "6000"


@pytest.mark.parametrize("port", ["0", "65536", "99999", "5 432", "abc"])
def test_refuses_a_port_that_does_not_exist(tmp_path: Path, port: str) -> None:
    result = run_setup(tmp_path, DATABASE_PORT=port)

    assert result.returncode == 1
    assert "from 1 to 65535" in result.stderr
    assert not list(tmp_path.glob(".env*"))


def test_keeps_existing_passwords(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("DATABASE_APP_PASSWORD=existing\n", encoding="utf-8")

    result = run_setup(tmp_path)

    assert result.returncode == 1
    assert "already exists" in result.stderr
    assert read_settings(tmp_path / ".env") == {"DATABASE_APP_PASSWORD": "existing"}


def test_stops_when_old_data_exists(tmp_path: Path) -> None:
    result = run_setup(tmp_path, docker=OLD_VOLUME)

    assert result.returncode == 1
    assert "keeps its old passwords" in result.stderr
    assert "docker compose down --volumes" in result.stderr
    assert not list(tmp_path.glob(".env*"))


def test_stops_when_docker_is_not_running(tmp_path: Path) -> None:
    result = run_setup(tmp_path, docker=NOT_RUNNING)

    assert result.returncode == 1
    assert "Docker is not running" in result.stderr


@pytest.mark.parametrize(
    "line",
    [
        '- "127.0.0.1:${DATABASE_PORT:-5442}:5432"',
        "mem_limit: 1g",
        # At any other path the data would be lost together with the container.
        "- database-data:/var/lib/postgresql",
    ],
)
def test_the_server_is_private_limited_and_keeps_its_data(line: str) -> None:
    lines = (DEPLOY_FOLDER / "compose.yaml").read_text(encoding="utf-8").splitlines()

    assert line in [text.strip() for text in lines]


def test_the_server_opens_one_port_only() -> None:
    text = (DEPLOY_FOLDER / "compose.yaml").read_text(encoding="utf-8")

    assert text.count(":5432") == 1
