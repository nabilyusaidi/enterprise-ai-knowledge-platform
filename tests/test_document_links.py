"""Checks that links between our documents work, and that the README links every setup guide."""

import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).parents[1]
CODE_BLOCK = re.compile(r"^( *)(`{3,})[^`\n]*\n.*?^ *\2`* *$", re.MULTILINE | re.DOTALL)
INLINE_CODE = re.compile(r"`[^`\n]*`")
# [text](target), with or without a title, and [name]: target.
LINK = re.compile(r"(?:\]\(|^ {0,3}\[[^\]\n]+\]: +)([^)\s]+)", re.MULTILINE)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
HEADING = re.compile(r"^#{1,6} +(.+?) *$", re.MULTILINE)


def documents() -> list[Path]:
    """Every Markdown file that is in the repository or could be committed to it."""
    git = shutil.which("git")
    assert git is not None
    listed = subprocess.run(  # noqa: S603 - only lists files of this repository
        [git, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "*.md"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout
    paths = {ROOT / name for name in listed.split("\0") if name}
    return sorted(path for path in paths if path.exists())


def text_without_code_blocks(document: Path) -> str:
    # A comment in a shell example looks like a heading.
    return CODE_BLOCK.sub("", document.read_text(encoding="utf-8"))


def anchors(document: Path) -> set[str]:
    """The names GitHub gives to the headings of a document."""
    found: set[str] = set()
    for heading in HEADING.findall(text_without_code_blocks(document)):
        visible = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        name = re.sub(r"[^\w\- ]", "", visible.lower()).replace(" ", "-")
        repeats = 0
        while (anchor := f"{name}-{repeats}" if repeats else name) in found:
            repeats += 1
        found.add(anchor)
    return found


def text_without_code(document: Path) -> str:
    return INLINE_CODE.sub("", text_without_code_blocks(document))


def broken_links(document: Path) -> list[str]:
    broken = []
    for link in LINK.findall(text_without_code(document)):
        if re.match(r"[a-z]+:", link):
            continue
        file_name, _, anchor = unquote(link).partition("#")
        target = document.parent / file_name if file_name else document
        if not target.exists() or (
            anchor and target.suffix == ".md" and anchor not in anchors(target)
        ):
            broken.append(link)
    return broken


def guides_not_linked(page: Path, folder: Path) -> list[str]:
    """The guides in a folder that a page does not show a link to."""
    links = LINK.findall(HTML_COMMENT.sub("", text_without_code(page)))
    linked = {(page.parent / unquote(link).partition("#")[0]).resolve() for link in links}
    return sorted(
        str(guide.relative_to(folder))
        for guide in folder.rglob("*.md")
        if guide.resolve() not in linked
    )


@pytest.mark.parametrize("document", documents(), ids=lambda path: str(path.relative_to(ROOT)))
def test_links_lead_to_an_existing_file_and_heading(document: Path) -> None:
    assert broken_links(document) == []


def test_a_missing_file_or_heading_is_found(tmp_path: Path) -> None:
    (tmp_path / "guide.md").write_text(
        "# Set up `one` thing\n\n## Run\n\n## Run\n\n```bash\n# Only a comment\n```\n",
        encoding="utf-8",
    )
    (tmp_path / "main.py").touch()
    page = tmp_path / "page.md"
    good = (
        "[a](guide.md) [b](guide.md#set-up-one-thing) [c](guide.md#run-1) [d](#page) "
        "[k](main.py#L1) `[l](code.md)`"
    )
    bad = (
        '[e](gone.md) [f](guide.md#stop) [g](guide.md#only-a-comment) [h](#gone) [i](old.md "Old")'
    )
    page.write_text(
        f"# Page\n\n{good}\n{bad}\n[m](https://github.com/)\n\n[j]: lost.md\n", encoding="utf-8"
    )

    assert broken_links(page) == [
        "gone.md",
        "guide.md#stop",
        "guide.md#only-a-comment",
        "#gone",
        "old.md",
        "lost.md",
    ]


def test_the_readme_links_every_setup_guide() -> None:
    folder = ROOT / "docs" / "setup"
    assert folder.is_dir()
    assert guides_not_linked(ROOT / "README.md", folder) == []


def test_a_guide_without_a_link_is_found(tmp_path: Path) -> None:
    folder = tmp_path / "setup"
    (folder / "lab").mkdir(parents=True)
    names = ("linked", "part", "only-named", "only-code", "hidden", "other-folder", "lab/inner")
    for name in names:
        (folder / f"{name}.md").touch()
    page = tmp_path / "page.md"
    page.write_text(
        "[a](setup/linked.md) [b](setup/part.md#run) setup/only-named.md "
        "`[c](setup/only-code.md)` [d](other-folder.md)\n"
        "<!-- [e](setup/hidden.md)\n-->\n",
        encoding="utf-8",
    )

    assert guides_not_linked(page, folder) == [
        "hidden.md",
        "lab/inner.md",
        "only-code.md",
        "only-named.md",
        "other-folder.md",
    ]
