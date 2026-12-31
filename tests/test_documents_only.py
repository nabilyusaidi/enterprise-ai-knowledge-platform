"""The short CI run is only for pull requests that change nothing but documents."""

import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / ".github" / "scripts" / "documents-only.sh"
TIMEOUT_SECONDS = 10


def git(folder: Path, *arguments: str) -> None:
    program = shutil.which("git")
    assert program is not None
    identity = ["-c", "user.name=Test", "-c", "user.email=test@localhost"]
    subprocess.run(  # noqa: S603 - fixed commands in a temporary folder
        [program, *identity, *arguments],
        cwd=folder,
        check=True,
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
    )


def write(folder: Path, name: str, text: str) -> None:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def commit(folder: Path) -> None:
    git(folder, "add", "--all")
    git(folder, "commit", "--quiet", "--allow-empty", "--message", "change")


def answer(folder: Path) -> str:
    result = subprocess.run(  # noqa: S603 - runs only the script in this repository
        [str(SCRIPT)],
        cwd=folder,
        check=True,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
    )
    return result.stdout.strip()


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """A repository with one commit on main and an open branch."""
    git(tmp_path, "init", "--quiet", "--initial-branch", "main")
    write(tmp_path, "src/app.py", "print()\n")
    commit(tmp_path)
    git(tmp_path, "switch", "--quiet", "--create", "change")
    return tmp_path


def merge(folder: Path) -> None:
    git(folder, "switch", "--quiet", "main")
    git(folder, "merge", "--quiet", "--no-ff", "--message", "merge", "change")


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (["docs/plans/plan.md", "README.md", "CHANGELOG.md", ".github/CONTRIBUTING.md"], "true"),
        (["docs/plan.md", "src/app.py"], "false"),
        (["samples/wazuh/runbooks/new-service.md"], "false"),
        (["docs/script.py"], "false"),
        ([".github/workflows/ci.yml"], "false"),
        (["src/README.md"], "false"),
    ],
)
def test_only_documents_get_the_short_run(
    repository: Path, names: list[str], expected: str
) -> None:
    for name in names:
        write(repository, name, "changed\n")
    commit(repository)
    merge(repository)

    assert answer(repository) == expected


def test_code_in_an_earlier_commit_gets_the_full_run(repository: Path) -> None:
    write(repository, "src/app.py", "changed\n")
    commit(repository)
    write(repository, "docs/plan.md", "changed\n")
    commit(repository)
    merge(repository)

    assert answer(repository) == "false"


def test_code_moved_into_the_documents_gets_the_full_run(repository: Path) -> None:
    (repository / "docs").mkdir()
    git(repository, "mv", "src/app.py", "docs/app.md")
    commit(repository)
    merge(repository)

    assert answer(repository) == "false"


def test_removed_code_gets_the_full_run(repository: Path) -> None:
    git(repository, "rm", "--quiet", "src/app.py")
    write(repository, "docs/plan.md", "changed\n")
    commit(repository)
    merge(repository)

    assert answer(repository) == "false"


def test_a_pull_request_without_changes_gets_the_full_run(repository: Path) -> None:
    commit(repository)
    merge(repository)

    assert answer(repository) == "false"


def test_a_commit_that_is_no_merge_gets_the_full_run(repository: Path) -> None:
    write(repository, "docs/plan.md", "changed\n")
    commit(repository)

    assert answer(repository) == "false"
