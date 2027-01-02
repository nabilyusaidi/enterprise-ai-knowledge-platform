"""Only `person_indexer` may ask Wazuh with the login of a session.

It ends the session when Wazuh refuses the login. A route that opens the connection itself could
catch the error and keep the session alive.
"""

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

import knowledge_platform.api

API = Path(knowledge_platform.api.__file__).parent
CONNECTIONS = frozenset({"Indexer", "WazuhConnection"})
# Each place that may open a connection, or hand one out, as file and name in that file.
MAY_OPEN = frozenset(
    {
        ("person_wazuh.py", "WazuhConnection"),
        ("person_wazuh.py", "person_indexer"),
    }
)
# The line in `create_app` that sets the connection up. Its routes are looked at as all others.
SETS_UP = ("app.py", "app.state.wazuh = WazuhConnection(")
# The sign-in has no session yet. It may only check a login.
MAY_CHECK = frozenset({("sign_in.py", "sign_in")})


def openings(file: str, code: str) -> Iterator[str]:
    """Each place in the code that opens a connection, or could do it."""
    for statement in ast.parse(code).body:
        place = (file, getattr(statement, "name", ""))
        if place in MAY_OPEN:
            continue
        parts = statement.body if place == ("app.py", "create_app") else [statement]
        for part in parts:
            if (file, ast.unparse(part)[: len(SETS_UP[1])]) == SETS_UP:
                continue
            for line, found in _openings(part, place in MAY_CHECK, is_type=False):
                yield f"{file}:{line} {found}"


def _openings(node: ast.AST, may_check: bool, *, is_type: bool) -> Iterator[tuple[int, str]]:
    if isinstance(node, ast.ImportFrom | ast.Import):
        for alias in node.names:
            # Under another name, this check would not find it again.
            if alias.name.rpartition(".")[2] in CONNECTIONS and alias.asname:
                yield node.lineno, f"{alias.name} as {alias.asname}"
        return
    if may_check and isinstance(node, ast.Attribute) and node.attr == "check":
        # Goes on behind `state.wazuh`, which may be used for this.
        node = node.value.value if _is_wazuh(node.value) else node
    name = getattr(node, "attr", getattr(node, "id", None))
    if (name in CONNECTIONS and not is_type) or _is_wazuh(node) or _is_name_of_a_class(node):
        yield node.lineno, name or "wazuh"
    for field, value in ast.iter_fields(node):
        # An annotation names the class without opening anything. A call inside it does open.
        inside_type = field in {"annotation", "returns"} or (
            isinstance(node, ast.Subscript) and field == "slice"
        )
        for child in value if isinstance(value, list) else [value]:
            if isinstance(child, ast.AST):
                yield from _openings(
                    child,
                    may_check,
                    is_type=(is_type or inside_type) and not isinstance(child, ast.Call),
                )


def _is_wazuh(node: ast.AST) -> bool:
    """`app.state.wazuh`, also as `state["wazuh"]` or `getattr(state, "wazuh")`."""
    return (isinstance(node, ast.Attribute) and node.attr == "wazuh") or (
        isinstance(node, ast.Constant) and node.value == "wazuh"
    )


def _is_name_of_a_class(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value in CONNECTIONS


def test_only_person_indexer_opens_wazuh_for_a_session() -> None:
    files = sorted(API.rglob("*.py"))
    assert len(files) > 10

    found = [
        opening
        for file in files
        for opening in openings(str(file.relative_to(API)), file.read_text(encoding="utf-8"))
    ]

    assert found == [], "use Depends(person_indexer), see docs/interfaces.md"


@pytest.mark.parametrize(
    "line",
    [
        "async with Indexer(settings, request.state.login) as indexer: ...",
        "async with wazuh_pack.Indexer(settings, request.state.login) as indexer: ...",
        "make = Indexer",
        "make = partial(Indexer, settings)",
        "async with request.app.state.wazuh.open(request.state.login) as indexer: ...",
        "connection = request.app.state.wazuh",
        "connection = getattr(wazuh_pack, 'Indexer')",
        "connection = getattr(request.app.state, 'wazuh')",
        "connection = request.app.state['wazuh']",
        "await request.app.state.wazuh.check(request.state.login)",
        "connection = WazuhConnection(settings)",
        "from knowledge_platform.packs.wazuh import Indexer as Connection",
    ],
)
def test_the_check_above_finds_every_other_way(line: str) -> None:
    assert list(openings("alerts.py", f"async def route(request):\n    {line}"))
    assert list(openings("alerts.py", f"async def person_indexer(request):\n    {line}"))


def test_the_check_above_also_looks_at_the_routes_in_create_app() -> None:
    set_up = "def create_app():\n    app.state.wazuh = WazuhConnection(settings)\n"
    route = "    @app.get('/alerts')\n    async def alerts(request):\n"
    opens = "        async with app.state.wazuh.open(request.state.login) as indexer: ...\n"

    assert list(openings("app.py", set_up)) == []
    assert list(openings("app.py", set_up + route + opens))


def test_the_check_above_finds_a_connection_in_a_dependency() -> None:
    code = "async def route(i: Annotated[Indexer, Depends(lambda: Indexer(s, l))]): ..."
    assert list(openings("alerts.py", code))
    code = "async def route(i: Annotated[Indexer, Depends(partial(Indexer, s))]): ..."
    assert list(openings("alerts.py", code))


def test_the_sign_in_may_only_check_a_login() -> None:
    start = "async def sign_in(request):\n    await request.app.state.wazuh"
    assert not list(openings("sign_in.py", f"{start}.check(login)"))
    assert list(openings("sign_in.py", f"{start}.open(login)"))


@pytest.mark.parametrize(
    "code",
    [
        "from knowledge_platform.packs.wazuh import Indexer",
        "async def route(indexer: Annotated[Indexer, Depends(person_indexer)]) -> None: ...",
        "PersonIndexer = Annotated[Indexer, Depends(person_indexer)]",
        "type PersonIndexer = Annotated[Indexer, Depends(person_indexer)]",
        "async def find(indexer: Indexer, text: str) -> Answer: ...",
    ],
)
def test_a_route_that_uses_person_indexer_is_accepted(code: str) -> None:
    assert list(openings("alerts.py", code)) == []
