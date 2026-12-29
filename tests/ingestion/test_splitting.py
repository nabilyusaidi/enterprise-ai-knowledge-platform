from itertools import pairwise

import pytest
from wazuh_samples import RUNBOOK_DOCUMENTS

from knowledge_platform.core import Document
from knowledge_platform.ingestion import MAX_PASSAGE_LENGTH, Passage, split_text

LONG = 3 * MAX_PASSAGE_LENGTH


def words(length: int, separator: str = " ") -> str:
    """Return different words, so every part of the text can be found in one place only."""
    size = len(f"w00000{separator}")
    return separator.join(f"w{number:05}" for number in range(length // size))


def sections(passages: tuple[Passage, ...]) -> list[str | None]:
    return [passage.section for passage in passages]


def assert_nothing_is_lost(text: str, passages: tuple[Passage, ...]) -> None:
    """Find every passage in the text, and check that only white space lies between them."""
    start = end = 0
    for passage in passages:
        start = text.find(passage.text, start)
        assert start >= 0, f"passage {passage.number} is not a part of the text"
        assert not text[end:start].strip()
        end = start + len(passage.text)
    assert not text[end:].strip()


def assert_within_limit(passages: tuple[Passage, ...]) -> None:
    assert all(0 < len(passage.text) <= MAX_PASSAGE_LENGTH for passage in passages)


def assert_no_passage_repeats_the_one_before(passages: tuple[Passage, ...]) -> None:
    for before, after in pairwise(passages):
        assert before.text not in after.text, f"passage {before.number} is repeated whole"


def overlap_length(before: Passage, after: Passage) -> int:
    """Return how much of the end of `before` is the start of `after`. The text has no repeats."""
    start = before.text.find(after.text[:30])
    assert start >= 0, f"passages {before.number} and {after.number} do not overlap"
    assert after.text.startswith(before.text[start:])
    return len(before.text) - start


@pytest.mark.parametrize("document", RUNBOOK_DOCUMENTS, ids=lambda item: item.ref.source_id)
def test_a_runbook_is_split_without_losing_text(document: Document) -> None:
    passages = split_text(document.text)

    assert_nothing_is_lost(document.text, passages)
    assert_within_limit(passages)
    assert len(passages) > 1
    assert "**Rules:**" in passages[0].text


@pytest.mark.parametrize(
    "text",
    [
        words(LONG),
        words(LONG, "\n"),
        words(LONG, "\n\n"),
        words(LONG, ". "),
        words(LONG, ""),
        f"Intro.\n\n# One\n\n{words(LONG)}\n\n## Two\n\nShort.",
        f"# {words(LONG)}\n\nBody.",
        f"# One\n\nShort.\n\n{words(LONG, '')}\n\nEnd.",
        f"# One\n\nShort.\n\n{words(LONG)}",
        f"# One\n\nShort.\n\n{words(LONG, '\n')}",
        f"Start{' ' * LONG}end",
        "# Only a heading",
        "# One\n\n## Two\n\n### Three",
    ],
    ids=[
        "one paragraph",
        "lines",
        "paragraphs",
        "sentences",
        "one word",
        "sections",
        "long heading",
        "long word after a short paragraph",
        "long paragraph after a short one",
        "long list after a short paragraph",
        "a wide gap",
        "heading only",
        "headings only",
    ],
)
def test_no_text_is_lost_and_no_passage_is_too_long(text: str) -> None:
    passages = split_text(text)

    assert_nothing_is_lost(text, passages)
    assert_within_limit(passages)
    assert_no_passage_repeats_the_one_before(passages)
    assert [passage.number for passage in passages] == list(range(len(passages)))
    assert split_text(text) == passages


def test_text_is_split_at_headings_and_text_before_the_first_one_is_kept() -> None:
    text = "Intro.\n\n# Title\n\nAbout.\n\n## Check\n\nLook.\n\n## Do ##\n\nAct."

    assert split_text(text) == (
        Passage(number=0, section=None, text="Intro."),
        Passage(number=1, section="Title", text="# Title\n\nAbout."),
        Passage(number=2, section="Title > Check", text="## Check\n\nLook."),
        Passage(number=3, section="Title > Do", text="## Do ##\n\nAct."),
    )


def test_a_section_name_holds_only_the_headings_above_it() -> None:
    text = "# A\na\n### B\nb\n## C\nc\n# D\nd"

    assert sections(split_text(text)) == ["A", "A > B", "A > C", "D"]


def test_a_heading_without_text_stays_with_the_section_below_it() -> None:
    passages = split_text("# A\n\n## B\n\nText.\n\n## Empty\n\n## C\n\nMore.")

    assert [(item.section, item.text) for item in passages] == [
        ("A > B", "# A\n\n## B\n\nText."),
        ("A > Empty", "## Empty"),
        ("A > C", "## C\n\nMore."),
    ]


@pytest.mark.parametrize(
    "text", ["Plain text.", "#hashtag", "####### Seven", "    # Indented code"]
)
def test_text_without_headings_has_no_section(text: str) -> None:
    assert split_text(text) == (Passage(number=0, section=None, text=text.strip()),)


@pytest.mark.parametrize(
    "code",
    [
        "```bash\n# comment\n```",
        "~~~\n# comment\n~~~",
        "````\n```\n# comment\n````",
        "```\n~~~\n# comment\n```",
        "```\n# comment\n``` not the end\n# comment\n```",
        "  ```\n# comment\n  ```",
    ],
)
def test_a_heading_inside_a_code_block_is_not_a_heading(code: str) -> None:
    passages = split_text(f"# A\n\n{code}\n\n# B\n\nText.")

    assert sections(passages) == ["A", "B"]


@pytest.mark.parametrize(
    "code",
    [
        "- ```bash\n  # list users\n  ```",
        "* ~~~\n  # list users\n  ~~~",
        "+ ```\n  # list users\n  ```",
        "1. ```bash\n   # list users\n   ```",
        "1) ```bash\n   # list users\n   ```",
        "10. ```bash\n    # list users\n    ```",
        "- - ```bash\n    # list users\n    ```",
        "- 1. ```bash\n     # list users\n     ```",
        "- Item\n  - ```bash\n    # list users\n    ```",
        "-\t```bash\n\t# list users\n\t```",
        "- ```bash\n  # list users\n\n  # more\n  ```",
        "- ```bash\n  - ```\n  # list users\n  ```",
        "- ```bash\n  list\n```",
        "- - ```bash\n    list\n  ```",
        "- Item\n\n  ```\n  # list users\n    ```",
        "1. Item\n\n   ```\n   # list users\n    ```",
        "1. Item\n\n   ```\n   # list users\n      ```",
        "- ```bash\n  list\n- ```bash\n  # list users\n  ```",
        "```\n- ```\n# list users\n```",
        "```\n    ```\n# list users\n```",
    ],
)
def test_a_code_block_in_a_list_holds_no_headings_and_ends(code: str) -> None:
    passages = split_text(f"# A\n\n{code}\n\n# B\n\nText.\n\n# C\n\nText.")

    assert sections(passages) == ["A", "B", "C"]


def test_closing_marks_may_be_indented_a_little_more_than_the_list_item() -> None:
    text = "# A\n\n- ```\n  # comment\n     ```\n\n  # B\n\n  Text."

    assert sections(split_text(text)) == ["A", "B"]


def test_a_code_block_that_is_never_closed_ends_with_its_list_item() -> None:
    assert sections(split_text("# A\n\n- ```bash\n  # comment\n\n# B\n\nText.")) == ["A", "B"]


def test_code_on_one_line_does_not_open_a_code_block() -> None:
    assert sections(split_text("```code```\n\n# A\n\nText.")) == [None, "A"]


@pytest.mark.parametrize("line_ending", ["\r\n", "\r"])
def test_line_endings_do_not_change_the_passages(line_ending: str) -> None:
    text = f"# A\n\n{words(LONG, '\n\n')}\n\n## B\n\n```\n# comment\n```"

    assert split_text(text.replace("\n", line_ending)) == split_text(text)


@pytest.mark.parametrize("text", ["", " ", "\n\n", "\r\n \t\r\n"])
def test_blank_text_has_no_passages(text: str) -> None:
    assert split_text(text) == ()


def test_a_section_that_fits_the_limit_is_not_cut() -> None:
    text = "# A\n\n" + "x" * (MAX_PASSAGE_LENGTH - 5)

    assert [item.text for item in split_text(text)] == [text]
    assert len(split_text(text + "x")) == 2


def test_a_long_section_is_cut_between_paragraphs() -> None:
    paragraphs = [f"P{number} " + words(500) for number in range(8)]

    # A line of spaces separates paragraphs too.
    passages = split_text("# A\n\n" + "\n \n".join(paragraphs))

    assert len(passages) > 1
    assert all(passage.text.endswith("w00070") for passage in passages)


def test_a_heading_is_not_cut_off_from_a_long_paragraph() -> None:
    first = split_text(f"# A\n\n{words(LONG)}")[0]

    assert len(first.text) > MAX_PASSAGE_LENGTH / 2


@pytest.mark.parametrize("length", range(1, MAX_PASSAGE_LENGTH, 50))
def test_a_first_paragraph_of_any_length_is_not_repeated_whole(length: int) -> None:
    passages = split_text(f"# A\n\n{'x' * length}\n\n{words(LONG)}")

    assert_no_passage_repeats_the_one_before(passages)


@pytest.mark.parametrize(
    ("unit", "separator", "end"),
    [
        ("U{0:04}a one. {0:04}b two E", "\n", "E"),
        ("U{0:04} one two three E", ". ", "E."),
        ("U{0:04}E", " ", "E"),
    ],
    ids=["line", "sentence", "word"],
)
def test_a_long_paragraph_is_cut_between_its_parts(unit: str, separator: str, end: str) -> None:
    # Every part starts with U and ends with E, and neither letter is used anywhere else.
    text = separator.join(unit.format(number) for number in range(LONG // len(unit)))
    passages = split_text(text)

    assert len(passages) > 2
    assert all(passage.text.endswith(end) for passage in passages[:-1])
    assert all(passage.text.startswith("U") for passage in passages)


@pytest.mark.parametrize("separator", ["", " ", ". ", "\n", "\n\n"])
def test_the_overlap_is_long_enough_to_help_and_not_longer_than_needed(separator: str) -> None:
    passages = split_text(words(LONG, separator))

    lengths = [overlap_length(before, after) for before, after in pairwise(passages)]
    assert lengths
    assert all(90 <= length <= 200 for length in lengths)


def test_a_long_heading_is_not_cut_off_from_a_long_paragraph() -> None:
    heading = f"# {words(400)}"
    first = split_text(f"{heading}\n\n{words(LONG, '-')}")[0]

    assert first.text.startswith(heading)
    assert len(first.text) > len(heading) + MAX_PASSAGE_LENGTH / 2


def test_passages_overlap_only_inside_one_section() -> None:
    body = words(LONG)
    passages = split_text(f"# A\n\n{body}\n\n# B\n\nShort.")
    *cut, last = passages

    for before, after in pairwise(cut):
        shared = after.text.split()[0]
        assert before.text.count(shared) == 1
        assert after.text.startswith(before.text[before.text.index(shared) :])
    assert last.text == "# B\n\nShort."


def test_a_long_heading_is_shortened_in_the_section_name_only() -> None:
    heading = words(600)
    (passage,) = split_text(f"# {heading}\n\nText.")

    assert heading in passage.text
    assert 0 < len(passage.section or "") <= 200
    assert heading.startswith(passage.section or "?")


def test_a_long_section_name_keeps_the_innermost_headings() -> None:
    headings = [f"{'#' * level} H{level} {'x' * 80}" for level in range(1, 7)]
    text = "\n".join([*headings, "Text.", *["######\nMore."] * 3])
    names = sections(split_text(text))

    assert names[0] == f"H5 {'x' * 80} > H6 {'x' * 80}"
    # The empty headings take the place of H6.
    assert names[1:] == [f"H4 {'x' * 80} > H5 {'x' * 80}"] * 3


def test_a_section_name_does_not_skip_a_level_in_the_middle() -> None:
    text = f"# Top\n## {'m' * 150}\n### {'i' * 100}\nText."

    assert sections(split_text(text)) == ["i" * 100]


def test_a_section_name_is_never_too_long() -> None:
    for length in range(1, 300, 7):
        text = "\n".join(f"{'#' * level} {level}{'x' * length}" for level in range(1, 7))
        # The longest of these texts is cut, so it has more than one passage.
        (name,) = set(sections(split_text(text)))

        assert name is not None
        assert len(name) <= 200
        assert name.rpartition(" > ")[2] == f"6{'x' * length}"[:200]


@pytest.mark.parametrize(
    ("heading", "name"),
    [
        ("Red\x1b[31m", "Red[31m"),
        ("Safe\u202etxt.exe", "Safetxt.exe"),
        ("One\u200bword", "Oneword"),
        ("Two\t \u2028words\u00a0here", "Two words here"),
        ("A > B", "A \u203a B"),
        ("> B", "\u203a B"),
        ("A >\u200b> B", "A \u203a\u203a B"),
        ("\x1b\u202e", None),
        ("\u200b ##", None),
    ],
)
def test_a_section_name_is_clean_and_the_text_keeps_the_heading(
    heading: str, name: str | None
) -> None:
    (passage,) = split_text(f"# {heading}\n\nText.")

    assert passage.section == name
    assert passage.text == f"# {heading}\n\nText."


def test_a_limit_stops_early_and_changes_no_passage() -> None:
    text = "\n\n".join(f"# {number}\n\ntext" for number in range(50))

    assert split_text(text, limit=7) == split_text(text)[:7]
    assert split_text(text, limit=99) == split_text(text)
