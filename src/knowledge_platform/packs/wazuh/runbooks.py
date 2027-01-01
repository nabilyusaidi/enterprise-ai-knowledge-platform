"""Finds the runbooks that belong to the rule number of an alert.

Only the marked list in each file counts, because the text also names rules of other runbooks.
"""

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from knowledge_platform.core import ConnectorError
from knowledge_platform.packs.wazuh.file_connector import FileItem
from knowledge_platform.packs.wazuh.files import read_runbooks

_TITLE = re.compile(r"# (.+)")
# The empty line after it shows that the list does not go on.
_RULE_LIST = re.compile(r"^\*\*Rules:\*\*(.*)(?:\n[ \t]*$|\Z)", re.MULTILINE)
# Also finds a list that is written differently, which would otherwise be skipped without a word.
_ANY_LIST = re.compile(r"^[^\w\n]*rules[^\w\n:]*:", re.MULTILINE | re.IGNORECASE)
# Wazuh numbers its rules from 1 to 999999 and writes them without zeros in front.
_RULE_NUMBER = re.compile(r"[1-9][0-9]{0,5}")


@dataclass(frozen=True)
class Runbook:
    """One runbook file, with the rules it is for in the order of its list."""

    file_name: str
    title: str
    rules: tuple[str, ...]
    text: str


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


def read_runbooks_by_rule(folder: Path) -> RunbooksByRule:
    """Read every runbook in the folder.

    One file that cannot be used is a ConnectorError for the whole folder. Without that file,
    "none" could be wrong.
    """
    return RunbooksByRule([_runbook(item) for item in read_runbooks(folder)])


def _runbook(item: FileItem) -> Runbook:
    file = repr(item.source_id)
    text = item.content["text"]
    title = _TITLE.match(text)
    if title is None:
        raise ConnectorError(f"{file}: must start with a title, such as '# New service'")
    lists = _RULE_LIST.findall(text)
    if len(lists) != 1 or len(_ANY_LIST.findall(text)) != 1:
        raise ConnectorError(
            f"{file}: must have exactly one list of rules, on one line such as"
            " '**Rules:** 550, 554' with an empty line after it"
        )
    return Runbook(
        file_name=item.source_id, title=title[1], rules=_rules(file, lists[0]), text=text
    )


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
