"""Saved evidence is read in one place. A second way could show a copy without asking anyone."""

import ast
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

import knowledge_platform

ALLOWED = {
    # The table, and the function that loads from it.
    "storage/evidence.py",
    "storage/__init__.py",
    "storage/migrations/versions/0010_saved_evidence.py",
    # The one way to read it.
    "retrieval/saved_evidence.py",
}
TABLE, LOADER = "saved_evidence", "load_evidence"
NAMES = {TABLE, LOADER}
# The module retrieval.saved_evidence has the name of the table. SQL ignores upper and lower case.
IN_TEXT = re.compile(rf"(?<!retrieval\.)\b({TABLE}|{LOADER})\b", re.IGNORECASE)


def uses_of_the_table(code: str) -> list[int]:
    """The lines that name the table or its loader, in code or in a text such as SQL.

    It cannot see a name that is put together at run time.
    """
    tree = ast.parse(code)
    nodes = list(ast.walk(tree))
    is_module_here = any(
        isinstance(node, ast.ImportFrom) and _is_retrieval(node.module) and _imports(node, TABLE)
        for node in nodes
    )
    docstrings = set(_docstrings(nodes))
    return sorted(
        {
            node.lineno
            for node in nodes
            if _names_it(node, is_module_here=is_module_here) and id(node) not in docstrings
        }
    )


def _names_it(node: ast.AST, *, is_module_here: bool) -> bool:
    match node:
        case ast.ImportFrom():
            return not _is_retrieval(node.module) and any(_imports(node, name) for name in NAMES)
        case ast.Name(id=name):
            return name == LOADER or (name == TABLE and not is_module_here)
        case ast.Attribute(attr=name, value=owner):
            return name == LOADER or (name == TABLE and not _is_retrieval(ast.unparse(owner)))
        case ast.Constant(value=str(text)):
            return IN_TEXT.search(text) is not None
    return False


def _imports(node: ast.ImportFrom, name: str) -> bool:
    return any(alias.name == name for alias in node.names)


def _is_retrieval(module: str | None) -> bool:
    return module is not None and module.split(".")[-1] == "retrieval"


def _docstrings(nodes: list[ast.AST]) -> Iterator[int]:
    for node in nodes:
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            match node.body:
                case [ast.Expr(value=ast.Constant() as text), *_]:
                    yield id(text)


def test_no_other_code_reads_saved_evidence() -> None:
    package = Path(knowledge_platform.__file__).parent
    users = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if uses_of_the_table(path.read_text(encoding="utf-8"))
    }

    assert users == ALLOWED


@pytest.mark.parametrize(
    "code",
    [
        "select(saved_evidence)",
        "select(saved_evidence.c.copy_json)",
        "saved_evidence.select()",
        "rows = saved_evidence",
        "storage.evidence.saved_evidence.select()",
        'text("SELECT copy_json from saved_evidence")',
        'text("SELECT copy_json FROM SAVED_EVIDENCE")',
        'text("SELECT copy_json FROM public.saved_evidence")',
        "text('SELECT copy_json FROM \"saved_evidence\"')",
        'text("SELECT 1 FROM records, saved_evidence")',
        'text("SELECT copy_json FROM" " saved_evidence")',
        'text(f"SELECT {column} FROM saved_evidence")',
        'text("""\nSELECT copy_json\nFROM\n  saved_evidence\n""")',
        'metadata.tables["saved_evidence"]',
        'getattr(storage, "load_evidence")',
        "from knowledge_platform.storage.evidence import saved_evidence",
        "from knowledge_platform.storage.evidence import (\n  NewEvidence,\n  saved_evidence,\n)",
        "from knowledge_platform.storage.evidence import saved_evidence as table",
        "from knowledge_platform.storage import (\n    load_evidence,\n)",
        "storage.load_evidence(connection, ids, labels)",
    ],
)
def test_every_form_of_a_second_way_is_found(code: str) -> None:
    assert uses_of_the_table(code)


@pytest.mark.parametrize(
    "code",
    [
        "from knowledge_platform.retrieval.saved_evidence import (\n    read_saved_evidence,\n)",
        "import knowledge_platform.retrieval.saved_evidence",
        "from knowledge_platform.retrieval import saved_evidence\nsaved_evidence.TIME_LIMIT",
        "knowledge_platform.retrieval.saved_evidence.TIME_LIMIT",
        'import_module("knowledge_platform.retrieval.saved_evidence")',
        "await read_saved_evidence(engine, ids, checker, access_labels=labels)",
        '"""Reads from saved_evidence."""',
        "# select(saved_evidence)",
    ],
)
def test_the_module_of_the_same_name_is_no_false_alarm(code: str) -> None:
    assert uses_of_the_table(code) == []
