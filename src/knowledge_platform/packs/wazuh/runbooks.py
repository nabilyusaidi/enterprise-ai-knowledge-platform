"""Finds the runbooks that belong to the rule number of an alert, and ends its result with them.

Only the marked list in each file counts, because the text also names rules of other runbooks.
"""

import logging
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from urllib.parse import quote

from pydantic import ValidationError

from knowledge_platform.core import Conclusion, ConnectorError, Guide, Record
from knowledge_platform.packs.wazuh.file_connector import FileItem
from knowledge_platform.packs.wazuh.files import read_runbooks
from knowledge_platform.packs.wazuh.runbook_settings import RunbookSettings

logger = logging.getLogger(__name__)

_TITLE = re.compile(r"# (.+)")
# The empty line after it shows that the list does not go on.
_RULE_LIST = re.compile(r"^\*\*Rules:\*\*(.*)(?:\n[ \t]*$|\Z)", re.MULTILINE)
# Also finds a list that is written differently, which would otherwise be skipped without a word.
_ANY_LIST = re.compile(r"^[^\w\n]*rules[^\w\n:]*:", re.MULTILINE | re.IGNORECASE)
# The spaces of the first line with text are kept, because they can mark a block of commands.
_EMPTY_LINES = re.compile(r"\A(?:[ \t]*\n)+")
# Wazuh numbers its rules from 1 to 999999 and writes them without zeros in front.
_RULE_NUMBER = re.compile(r"[1-9][0-9]{0,5}")


@dataclass(frozen=True)
class Runbook:
    """One runbook file, with the rules it is for in the order of its list.

    `guide` is what a person gets to see: everything except the title line and the list.
    """

    file_name: str
    title: str
    rules: tuple[str, ...]
    text: str
    guide: Guide


class RunbooksByRule:
    """Looks up runbooks by rule number."""

    def __init__(self, runbooks: Iterable[Runbook]) -> None:
        by_rule: defaultdict[str, list[Runbook]] = defaultdict(list)
        for runbook in sorted(runbooks, key=lambda item: item.file_name):
            for rule in runbook.rules:
                by_rule[rule].append(runbook)
        self._by_rule = {rule: tuple(found) for rule, found in by_rule.items()}

    def find(self, rule: str) -> tuple[Runbook, ...]:
        """Return the runbooks that list the rule, by file name. Empty means that none does.

        A text that is not a rule number is a ValueError, so that it never looks like "none".
        """
        if not _RULE_NUMBER.fullmatch(rule):
            raise ValueError("a rule number must be a whole number from 1 to 999999")
        return self._by_rule.get(rule, ())


def read_runbooks_by_rule(folder: Path, settings: RunbookSettings | None = None) -> RunbooksByRule:
    """Read every runbook in the folder. They get a link when `settings` has an address.

    One file that cannot be used is a ConnectorError for the whole folder. Without that file,
    "none" could be wrong.
    """
    address = None if settings is None else settings.url
    return RunbooksByRule([_runbook(item, address) for item in read_runbooks(folder)])


def conclude_with_runbooks(
    folder: Path, settings: RunbookSettings | None = None
) -> Callable[[Record], Conclusion]:
    """Read the runbooks once, and return the function that gives the conclusion for an alert.

    Runbooks that cannot be used raise nothing here. Every conclusion then names the file, so the
    investigation still runs and the problem never looks like "no runbook". The log has it once.
    """
    try:
        runbooks = read_runbooks_by_rule(folder, settings)
    except ConnectorError as error:
        logger.error("Runbooks cannot be used: %s", error)  # noqa: TRY400 - the message says all
        unusable = Conclusion(
            problem="It is not known whether a runbook fits, because the runbooks cannot be used."
            f" {error}"
        )
        return lambda _: unusable
    return partial(_conclusion, runbooks)


def _conclusion(runbooks: RunbooksByRule, alert: Record) -> Conclusion:
    rule = alert.fields.get("rule_id", "")
    try:
        found = runbooks.find(rule)
    except ValueError:
        logger.warning(
            "Alert has no valid rule number instance=%.200r alert=%.200r",
            alert.ref.instance,
            alert.ref.source_id,
        )
        return Conclusion(
            problem="It is not known whether a runbook fits, because the alert has no valid rule"
            " number."
        )
    if not found:
        return Conclusion(text=f"No runbook lists rule {rule}.")
    count = "1 runbook lists" if len(found) == 1 else f"{len(found)} runbooks list"
    return Conclusion(
        text=f"{count} rule {rule}. The steps are advice. Nothing was carried out.",
        guides=tuple(runbook.guide for runbook in found),
    )


def _runbook(item: FileItem, address: str | None) -> Runbook:
    file = repr(item.source_id)
    text = item.content["text"]
    title = _TITLE.match(text)
    if title is None:
        raise ConnectorError(f"{file}: must start with a title, such as '# New service'")
    lists = list(_RULE_LIST.finditer(text))
    if len(lists) != 1 or len(_ANY_LIST.findall(text)) != 1:
        raise ConnectorError(
            f"{file}: must have exactly one list of rules, on one line such as"
            " '**Rules:** 550, 554' with an empty line after it"
        )
    rules = _rules(file, lists[0][1])
    around_list = (text[title.end() : lists[0].start()], text[lists[0].end() :])
    parts = (_EMPTY_LINES.sub("", part).rstrip() for part in around_list)
    return Runbook(
        file_name=item.source_id,
        title=title[1],
        rules=rules,
        text=text,
        guide=_guide(
            item.source_id, title[1], "\n\n".join(part for part in parts if part), address
        ),
    )


def _link(address: str | None, file_name: str) -> str | None:
    if address is None:
        return None
    # Every slash is encoded and the name ends in ".md", so it is never ".." and stays one part.
    # A name that is not UTF-8 is encoded too, and the guide then refuses it with a clear error.
    return f"{address}/{quote(file_name, safe='', errors='surrogateescape')}"


def _guide(file_name: str, title: str, steps: str, address: str | None) -> Guide:
    guide = None
    try:
        guide = Guide(name=title, steps=steps, file_name=file_name, link=_link(address, file_name))
    except ValidationError as error:
        wrong = ", ".join(str(part["loc"][0]) for part in error.errors())
    # Raised here, because an error raised above would keep the first one and the text of the file.
    if guide is None:
        raise ConnectorError(
            f"{file_name!r}: the title, the steps and the file name must not be empty or hold"
            f" characters that cannot be stored (wrong: {wrong})"
        )
    return guide


def _rules(file: str, listed: str) -> tuple[str, ...]:
    rules = []
    for position, part in enumerate(listed.split(","), start=1):
        # One space before each number, so that every reader of the line finds the same rules.
        if not part.startswith(" ") or not _RULE_NUMBER.fullmatch(part[1:]):
            raise ConnectorError(
                f"{file}: number {position} in the list of rules has a wrong form. Write it like"
                " '**Rules:** 550, 554', with numbers from 1 to 999999"
            )
        rules.append(part[1:])
    if len(set(rules)) != len(rules):
        raise ConnectorError(f"{file}: the list of rules has the same rule twice")
    return tuple(rules)
