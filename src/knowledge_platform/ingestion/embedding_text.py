"""Builds the text that is embedded for a chunk."""

import unicodedata

from knowledge_platform.ingestion.splitting import (
    MAX_PASSAGE_LENGTH,
    SPLITTING_VERSION,
    clean_title,
)

# Stored with every chunk. The second part changes when `text_to_embed` or `title_to_embed` does.
CHUNK_VERSION = f"{SPLITTING_VERSION}/title-1"
# Cleaning goes through every character, and a title has no limit of its own.
LONGEST_TITLE_READ = 4000
# A title and a section name have at most 200 characters each, plus the signs around them.
LARGEST_TEXT = MAX_PASSAGE_LENGTH + 405
CHECK_START = "Server check"
# Numbers and signs give more tokens than words do, so this is about as heavy as a real log.
_CHECK_LINE = (
    "Dec 29 10:15:42 web-01 sshd[1234]: Failed password for root from 203.0.113.7 port 51234\n"
)


def title_to_embed(title: str) -> str:
    return _without_hidden_text(clean_title(title[:LONGEST_TITLE_READ]))


def text_to_embed(title: str, section: str | None, text: str) -> str:
    """The passage with its place in front, because a passage often leaves out its subject.

    `title` comes from `title_to_embed`.
    """
    section = _without_hidden_text(section or "")
    if not section:
        place = title
    elif not title or section == title or section.startswith(f"{title} > "):
        place = section
    else:
        place = f"{title} > {section}"
    return f"{place}\n\n{text}" if place else text


def texts_for_check(count: int) -> list[str]:
    """Different texts of the largest normal size, to see whether the server can embed a batch."""
    lines = _CHECK_LINE * (LARGEST_TEXT // len(_CHECK_LINE) + 1)
    return [f"{CHECK_START} {number}\n{lines}"[:LARGEST_TEXT] for number in range(count)]


def _without_hidden_text(name: str) -> str:
    """Leave out variation selectors and tag characters, which can hide a text in a title."""
    return "".join(filter(_is_shown, name)).strip()


def _is_shown(character: str) -> bool:
    is_tag = "\U000e0000" <= character <= "\U000e007f"
    return not is_tag and "VARIATION SELECTOR" not in unicodedata.name(character, "")
