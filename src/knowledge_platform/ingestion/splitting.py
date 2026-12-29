"""Splits the text of a document into passages that make sense on their own."""

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice

MAX_PASSAGE_LENGTH = 1500  # characters, with the overlap
_OVERLAP = 200
_MAX_NEW_TEXT = MAX_PASSAGE_LENGTH - _OVERLAP
# Longer than the overlap, so no passage is repeated whole in the next one.
_MIN_NEW_TEXT = 300
_MAX_SECTION_NAME = 200
_LEVEL_SEPARATOR = " > "
# Stored with every chunk. Change it whenever the splitting rules or the sizes above change.
SPLITTING_VERSION = "headings-1"

_HEADING = re.compile(r" {0,3}(#{1,6})(?=[ \t]|$)")
# The marks may follow list markers, as in "- 1. ```". The "+" after a count forbids backtracking.
_FENCE_START = re.compile(r"( {0,3}+(?:(?:[-*+]|[0-9]{1,9}+[.)])[ \t]{1,4}+)*+)(`{3,}+|~{3,}+)")
_FENCE_END = re.compile(r"[ \t]*+(`{3,}+|~{3,}+)[ \t]*+$")
_INDENT = re.compile(r"[ \t]*+")
_TAB_SIZE = 4
_TEXT = re.compile(r"\S")


@dataclass(frozen=True, slots=True)
class Passage:
    """A part of a text. `section` is its heading with the headings above it, such as "A > B".

    A long name keeps only its innermost headings, and text without a heading has None.
    Passages are numbered from 0.
    """

    number: int
    section: str | None
    text: str


@dataclass(frozen=True, slots=True)
class _Section:
    name: str | None
    text: str
    heading_length: int


@dataclass(frozen=True, slots=True)
class _Fence:
    """An open code block. `indent` is the column of its opening marks.

    `column` is where the text of its list item starts. It is 0 when the marks are not on the
    first line of an item, so such a block ends only at its closing marks.
    """

    marks: str
    indent: int
    column: int


def split_text(text: str, *, limit: int | None = None) -> tuple[Passage, ...]:
    """Split Markdown or plain text at its headings, and long sections at their paragraphs.

    Only blank space between passages is left out. No passage is longer than MAX_PASSAGE_LENGTH.
    Passages of one section overlap when the section had to be cut. Blank text has no passages.
    With `limit` it stops after that many passages, so a huge text costs no more than needed.
    """
    parts = ((section.name, part) for section in _sections(text) for part in _cut_section(section))
    return tuple(
        Passage(number=number, section=name, text=part)
        for number, (name, part) in enumerate(islice(parts, limit))
    )


def _sections(text: str) -> Iterator[_Section]:
    path: tuple[tuple[int, str], ...] = ()
    lines: list[str] = []
    heading_lines = 0
    for line, heading in _with_headings(_lines(text)):
        if heading is None:
            lines.append(line)
            continue
        level = len(heading[1])
        has_text = any(lines[heading_lines:])
        # A heading without text of its own stays with the section below it.
        if has_text or not path or level <= path[-1][0]:
            yield _make_section(path, lines, heading_lines)
            lines = []
        path = (
            *(above for above in path if above[0] < level),
            (level, _heading_name(line[heading.end() :])),
        )
        lines.append(line)
        heading_lines = len(lines)
    yield _make_section(path, lines, heading_lines)


def _lines(text: str) -> list[str]:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return [line if line.strip() else "" for line in lines]


def _with_headings(lines: list[str]) -> Iterator[tuple[str, re.Match[str] | None]]:
    """Return every line with its heading match. A line in a code block is never a heading."""
    fence: _Fence | None = None
    for line in lines:
        if fence is not None and not _leaves_list_item(line, fence):
            fence = None if _closes(line, fence) else fence
            yield line, None
            continue
        fence = _open_fence(line)
        yield line, _HEADING.match(line)


def _open_fence(line: str) -> _Fence | None:
    match = _FENCE_START.match(line)
    if match is None:
        return None
    before, marks = match.groups()
    if marks[0] == "`" and "`" in line[match.end() :]:
        return None  # code within one line
    indent = _width(before)
    return _Fence(marks=marks, indent=indent, column=indent if before.strip() else 0)


def _closes(line: str, fence: _Fence) -> bool:
    match = _FENCE_END.match(line)
    return (
        match is not None
        and match[1][0] == fence.marks[0]
        and len(match[1]) >= len(fence.marks)
        and _indent(line) <= fence.indent + 3
    )


def _leaves_list_item(line: str, fence: _Fence) -> bool:
    """Tell whether the list item ended, and its code block with it.

    Closing marks count as part of the item even when they are not indented.
    """
    return bool(line) and _indent(line) < fence.column and not _closes(line, fence)


def _indent(line: str) -> int:
    return _width(_INDENT.match(line)[0])


def _width(text: str) -> int:
    return len(text.expandtabs(_TAB_SIZE))


def _heading_name(text: str) -> str:
    """Return the heading for use in a section name, or "" when nothing readable is in it."""
    name = _readable_line(text)
    without_marks = name.rstrip("#")
    # Closing marks need a space before them: "Do ##" is "Do", but "C#" stays "C#".
    if not without_marks or without_marks[-1].isspace():
        name = without_marks.rstrip()
    return _as_level(name)


def clean_title(title: str) -> str:
    """Return the title in the form that a heading has in a section name."""
    return _as_level(_readable_line(title))


def _as_level(name: str) -> str:
    # A ">" in a heading would look like a step between two levels.
    return name.replace(">", "\u203a")[:_MAX_SECTION_NAME].rstrip()


def _readable_line(text: str) -> str:
    return _one_line("".join(filter(_is_readable, _one_line(text))))


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _is_readable(character: str) -> bool:
    return unicodedata.category(character) not in {"Cc", "Cf"}


def _section_name(path: tuple[tuple[int, str], ...]) -> str | None:
    """Join the headings, and leave out the outer ones that make the name too long."""
    joined = ""
    for _, name in reversed(path):
        longer = _LEVEL_SEPARATOR.join(part for part in (name, joined) if part)
        if len(longer) > _MAX_SECTION_NAME:
            break
        joined = longer
    return joined or None


def _make_section(
    path: tuple[tuple[int, str], ...], lines: list[str], heading_lines: int
) -> _Section:
    return _Section(
        name=_section_name(path),
        text="\n".join(lines).strip(),
        heading_length=len("\n".join(lines[:heading_lines]).strip()),
    )


def _cut_section(section: _Section) -> Iterator[str]:
    text = section.text
    if len(text) <= MAX_PASSAGE_LENGTH:
        if text:
            yield text
        return
    start = overlap_start = 0
    while len(text) - start > _MAX_NEW_TEXT:
        end = _find_cut(text, start, section.heading_length)
        yield text[overlap_start:end].strip()
        # The text has no blank space at its end, so there is always more to find.
        next_start = _TEXT.search(text, end).start()
        overlap_start = _find_overlap(text, next_start)
        start = next_start
    yield text[overlap_start:].strip()


def _find_cut(text: str, start: int, heading_length: int) -> int:
    """Return where to end the passage: after a paragraph, a line, a sentence or a word."""
    longest = start + _MAX_NEW_TEXT
    cut = text.rfind("\n\n", start, longest + 2)
    if cut >= start + _MIN_NEW_TEXT and cut > heading_length:
        return cut
    for separator, kept in (("\n", 0), (". ", 1), (" ", 0)):
        cut = text.rfind(separator, start, longest + 1) + kept
        # An earlier cut would leave a very short passage.
        if cut >= start + _MAX_NEW_TEXT // 2:
            return cut
    return longest


def _find_overlap(text: str, start: int) -> int:
    """Return where the overlap before `start` begins: at a line, a sentence or a word."""
    earliest = start - _OVERLAP
    for separator in ("\n", ". ", " "):
        found = text.find(separator, earliest, start - _OVERLAP // 2)
        if found >= 0:
            return found + len(separator)
    return earliest
