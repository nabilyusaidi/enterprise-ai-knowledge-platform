import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).parents[1] / ".githooks" / "commit-msg"
HOOK_TIMEOUT_SECONDS = 10
MAX_SUBJECT_LENGTH = 72


def run_hook(message: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    message_file = tmp_path / "COMMIT_EDITMSG"
    message_file.write_text(message, encoding="utf-8")
    return subprocess.run(  # noqa: S603 - runs only the hook in this repository
        [str(HOOK), str(message_file)],
        capture_output=True,
        text=True,
        timeout=HOOK_TIMEOUT_SECONDS,
        check=False,
    )


def subject_of_length(length: int) -> str:
    prefix = "feat(core): "
    return prefix + "a" * (length - len(prefix))


@pytest.mark.parametrize(
    "message",
    [
        "feat(retrieval): add keyword search",
        "docs(decisions): record the storage choice\n\nExplains why.\n",
        "ci(repo): scan for leaked secrets",
        "\n# a comment line\nfix(connectors): retry on timeout\n",
        subject_of_length(MAX_SUBJECT_LENGTH),
        "Merge branch 'main' into feat/search",
        "Merge remote-tracking branch 'origin/main'",
        'Revert "feat(core): add a field"',
        'Reapply "feat(core): add a field"',
        subject_of_length(MAX_SUBJECT_LENGTH) + "  \r\n",
    ],
)
def test_accepts_valid_messages(message: str, tmp_path: Path) -> None:
    result = run_hook(message, tmp_path)

    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "message",
    [
        "",
        "add keyword search",
        "feat: add keyword search",
        "feature(retrieval): add keyword search",
        "feat(search): add keyword search",
        "feat(embedding): add a model",
        "feat(retrieval):add keyword search",
        "feat(retrieval): ",
        "feat(retrieval):  add keyword search",
        "Merged the search work",
        "Merge the two search paths",
        "wip\n\nfeat(retrieval): add keyword search",
    ],
)
def test_rejects_badly_shaped_messages(message: str, tmp_path: Path) -> None:
    result = run_hook(message, tmp_path)

    assert result.returncode == 1
    assert "type(scope): subject" in result.stderr
    assert ".github/CONTRIBUTING.md" in result.stderr


def test_rejects_a_subject_over_the_limit(tmp_path: Path) -> None:
    result = run_hook(subject_of_length(MAX_SUBJECT_LENGTH + 1), tmp_path)

    assert result.returncode == 1
    assert f"at most {MAX_SUBJECT_LENGTH}" in result.stderr
