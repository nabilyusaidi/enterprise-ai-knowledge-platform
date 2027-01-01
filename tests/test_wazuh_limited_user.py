"""Runs the script with a pretend curl that writes down each call and gives prepared answers."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "deploy" / "wazuh" / "add-limited-user.sh"
GUIDE = SCRIPT.parents[2] / "docs" / "setup" / "live-search.md"
TIMEOUT_SECONDS = 20
ADMIN_PASSWORD = 'admin "quoted" \\ pass'  # noqa: S105 - invented
USER_PASSWORD = 'new "pass\\word" 12'  # noqa: S105 - invented
OUR_USER = '{"anna":{"reserved":false,"description":"Reads only the alerts of team_a"}}'
OTHER_USER = '{"anna":{"reserved":false,"description":"Someone else"}}'
OUR_ROLE = (
    '{"alerts_team_a":{"reserved":false,"hidden":false,"cluster_permissions":[],'
    '"index_permissions":[{"index_patterns":["wazuh-alerts-*"],'
    '"dls":"{\\"term\\":{\\"agent.labels.team\\":\\"team_a\\"}}","fls":[],"masked_fields":[],'
    '"allowed_actions":["read"]}],"tenant_permissions":[],"static":false}}'
)
OWN_INDEX = '{"own_index":{"hosts":[],"users":["*"],"reserved":false,"backend_roles":[]}}'
ABSENT, MADE = ("404", "{}"), ("201", "{}")
ONLY_OUR_ROLE = ("200", '{"user_name":"anna","roles":["alerts_team_a"],"tenants":{}}')
MORE_ROLES = ("200", '{"roles":["alerts_team_a","own_index"]}')
COUNT = ("200", '{"count":7,"_shards":{}}')
INDEXES = ("200", "wazuh-alerts-4.x-2027.01.01\nwazuh-alerts-4.x-2026.12.31\n")
# User, role, right of all users, alert indexes, new role, new user, the roles that count, alerts.
NEW_USER = [ABSENT, ABSENT, ABSENT, INDEXES, MADE, MADE, ONLY_OUR_ROLE, COUNT]

PRETEND_CURL = f"""#!{sys.executable}
import json, os, pathlib, sys
folder = pathlib.Path(__file__).parent
calls = folder / "calls.jsonl"
number = len(calls.read_text().splitlines()) if calls.exists() else 0
with calls.open("a") as file:
    file.write(
        json.dumps(
            {{"arguments": sys.argv[1:], "input": sys.stdin.read(), "environment": [*os.environ]}}
        )
        + "\\n"
    )
status, body = json.loads((folder / "answers.json").read_text())[number]
if status.startswith("exit "):
    sys.exit(int(status[5:]))
sys.stdout.write(body + "\\n" + status)
"""


class Run:
    def __init__(self, folder: Path) -> None:
        self._commands = folder / "bin"
        self._commands.mkdir()
        # Only these can be found, so nothing else on this computer can be called.
        for name in ("bash", "dirname"):
            command = shutil.which(name)
            assert command is not None
            (self._commands / name).symlink_to(command)
        curl = self._commands / "curl"
        curl.write_text(PRETEND_CURL, encoding="utf-8")
        curl.chmod(0o700)
        self._authority = folder / "root-ca.pem"
        self._authority.write_text("invented", encoding="utf-8")

    def __call__(
        self, answers: list[tuple[str, str]], *typed: str, **environment: str
    ) -> subprocess.CompletedProcess[str]:
        (self._commands / "answers.json").write_text(json.dumps(answers), encoding="utf-8")
        return subprocess.run(  # noqa: S603 - runs only the script in this repository
            [str(SCRIPT)],
            input="".join(f"{line}\n" for line in typed),
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
            env={
                "PATH": str(self._commands),
                "INDEXER_CERTIFICATE_AUTHORITY": str(self._authority),
                **environment,
            },
        )

    @property
    def calls(self) -> list[dict]:
        file = self._commands / "calls.jsonl"
        lines = file.read_text(encoding="utf-8").splitlines() if file.exists() else []
        return [json.loads(line) for line in lines]


@pytest.fixture
def run(tmp_path: Path) -> Run:
    return Run(tmp_path)


def settings_of(call: dict) -> dict[str, str]:
    """What curl reads from standard input, without the quotes that its format needs."""
    lines = (line.split(" = ", 1) for line in call["input"].splitlines())
    # The escapes of curl that the script uses are the same as in JSON.
    return {name: json.loads(value) for name, value in lines}


ALL_ANSWERS = ("team_a", "anna", ADMIN_PASSWORD, USER_PASSWORD, USER_PASSWORD)


def test_adds_a_role_for_one_team_and_a_user(run: Run) -> None:
    result = run(NEW_USER, *ALL_ANSWERS)

    assert (result.returncode, result.stderr.count("Stopped")) == (0, 0)
    assert "anna can read the alerts of team_a: 7" in result.stdout
    asked, _, _, _, role, user, roles, count = run.calls
    assert [call["arguments"][-1].removeprefix("https://wazuh.indexer") for call in run.calls] == [
        "/_plugins/_security/api/internalusers/anna",
        "/_plugins/_security/api/roles/alerts_team_a",
        "/_plugins/_security/api/rolesmapping/own_index",
        "/_cat/indices/wazuh-alerts-*?h=index&expand_wildcards=all",
        "/_plugins/_security/api/roles/alerts_team_a",
        "/_plugins/_security/api/internalusers/anna",
        "/_plugins/_security/authinfo",
        "/wazuh-alerts-*/_count",
    ]
    assert "data-raw" not in settings_of(asked)
    role_body = json.loads(settings_of(role)["data-raw"])
    (permission,) = role_body["index_permissions"]
    assert role_body["cluster_permissions"] == []
    assert permission["index_patterns"] == ["wazuh-alerts-*"]
    assert permission["allowed_actions"] == ["read"]
    assert json.loads(permission["dls"]) == {"term": {"agent.labels.team": "team_a"}}
    user_body = json.loads(settings_of(user)["data-raw"])
    assert user_body["password"] == USER_PASSWORD
    assert user_body["opendistro_security_roles"] == ["alerts_team_a"]
    assert user_body["backend_roles"] == []
    assert settings_of(user)["user"] == f"admin:{ADMIN_PASSWORD}"
    for call in (roles, count):
        assert settings_of(call)["user"] == f"anna:{USER_PASSWORD}"


def test_shows_no_password_and_always_checks_the_certificate(run: Run) -> None:
    result = run(NEW_USER, *ALL_ANSWERS)

    assert len(run.calls) == len(NEW_USER)
    for call in run.calls:
        arguments = call["arguments"]
        # Otherwise a settings file in the home folder could switch the check off.
        assert arguments[0] == "--disable"
        assert "--cacert" in arguments
        assert not {"--insecure", "-k", "--user", "-u"} & set(arguments)
        for part in ('"quoted"', "pass\\word"):
            assert part not in " ".join(arguments)
    for part in (ADMIN_PASSWORD, USER_PASSWORD):
        assert part not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "wrong", ["", "Team", "1team", 'a"b', "a*", "a b", "a.b", "é", "a/b", "$(id)", "a" * 64]
)
@pytest.mark.parametrize("place", ["label", "name"])
def test_refuses_unusual_names_before_any_call(run: Run, wrong: str, place: str) -> None:
    names = (wrong, "anna") if place == "label" else ("team_a", wrong)

    result = run(NEW_USER, *names, *ALL_ANSWERS[2:])

    assert result.returncode == 1
    assert "small letters" in result.stderr
    assert run.calls == []


def test_a_second_run_gives_a_new_password(run: Run) -> None:
    again = [("200", OUR_USER), ("200", OUR_ROLE), ABSENT, INDEXES, ("200", "{}"), ("200", "{}")]

    result = run([*again, ONLY_OUR_ROLE, COUNT], *ALL_ANSWERS)

    assert result.returncode == 0
    assert "gets a new password" in result.stdout


def test_takes_the_right_to_write_away_from_all_users(run: Run) -> None:
    answers = [*NEW_USER[:2], ("200", OWN_INDEX), ("200", "{}"), *NEW_USER[3:]]

    result = run(answers, *ALL_ANSWERS[:3], "yes", *ALL_ANSWERS[3:])

    assert result.returncode == 0
    removal = run.calls[3]["arguments"]
    assert removal[removal.index("--request") + 1] == "DELETE"
    assert removal[-1].endswith("/rolesmapping/own_index")


@pytest.mark.parametrize("answer", ["no", "", "y"])
def test_changes_nothing_when_users_keep_the_right_to_write(run: Run, answer: str) -> None:
    result = run([*NEW_USER[:2], ("200", OWN_INDEX)], *ALL_ANSWERS[:3], answer, *ALL_ANSWERS[3:])

    assert result.returncode == 1
    assert "Nothing was changed" in result.stderr
    assert len(run.calls) == 3


def test_a_user_that_was_there_before_is_not_deleted(run: Run) -> None:
    answers = [("200", OUR_USER), ("200", OUR_ROLE), *NEW_USER[2:6], MORE_ROLES]

    result = run(answers, *ALL_ANSWERS)

    assert result.returncode == 1
    assert "has other roles too" in result.stderr
    assert all("DELETE" not in call["arguments"] for call in run.calls)


def test_the_environment_cannot_make_the_passwords_visible(run: Run) -> None:
    result = run(
        NEW_USER,
        *ALL_ANSWERS,
        SHELLOPTS="xtrace",
        SSLKEYLOGFILE="keys.txt",
        admin_password="x",  # noqa: S106 - only the name matters
        password="x",  # noqa: S106
        answer="x",
        reply="x",
    )

    assert result.returncode == 0
    for part in ('"quoted"', "pass\\word"):
        assert part not in result.stdout + result.stderr
    private = {"SSLKEYLOGFILE", "admin_password", "password", "answer", "reply"}
    assert all(not private & set(call["environment"]) for call in run.calls)


def test_keeps_the_spaces_around_a_password(run: Run) -> None:
    password = "  spaces around it  "  # noqa: S105 - invented

    result = run(NEW_USER, "team_a", "anna", f" {ADMIN_PASSWORD} ", password, password)

    assert result.returncode == 0
    assert settings_of(run.calls[0])["user"] == f"admin: {ADMIN_PASSWORD} "
    assert settings_of(run.calls[-1])["user"] == f"anna:{password}"


@pytest.mark.parametrize(
    ("answers", "message", "calls"),
    [
        ([("200", OTHER_USER)], "Nothing was changed", 1),
        ([("401", "Unauthorized")], "refused the password of admin", 1),
        ([("403", "{}")], "status 403", 1),
        ([("exit 60", "")], "certificate", 1),
        ([("exit 7", "")], "no answer", 1),
        ([ABSENT, ("200", OUR_ROLE.replace("read", "*"))], "exists with other rights", 2),
        (
            [ABSENT, ("200", OUR_ROLE.replace("team_a\\", "team_b\\"))],
            "exists with other rights",
            2,
        ),
        ([ABSENT, ("500", "{}")], "asked for the role", 2),
        ([ABSENT, ABSENT, ("500", "{}")], "rights of all users", 3),
        ([*NEW_USER[:3], ("403", "{}")], "asked for the alert indexes", 4),
        ([*NEW_USER[:3], ("200", "wazuh-alerts-4.x-2027.01.01\nanna\n")], "alerts: anna.", 4),
        ([*NEW_USER[:3], ("200", "wazuh-alerts-x\n")], "alerts: wazuh-alerts-x.", 4),
        ([*NEW_USER[:4], ("403", "{}")], "refused the role", 5),
        ([*NEW_USER[:5], ("400", "{}")], "too easy to guess", 6),
        ([*NEW_USER[:6], MORE_ROLES, ("200", "{}")], "was deleted again", 8),
        ([*NEW_USER[:6], MORE_ROLES, ("500", "{}")], "Delete that user now", 8),
        ([*NEW_USER[:7], ("403", "{}")], "cannot search the alerts", 8),
    ],
)
def test_stops_with_a_clear_message(
    run: Run, answers: list[tuple[str, str]], message: str, calls: int
) -> None:
    result = run(answers, *ALL_ANSWERS)

    assert result.returncode == 1
    assert message in result.stderr
    assert "Done" not in result.stdout
    assert len(run.calls) == calls


@pytest.mark.parametrize(
    ("passwords", "message"),
    [
        (("short", "short"), "at least 12"),
        ((USER_PASSWORD, USER_PASSWORD + "x"), "not the same"),
        (("", ""), "empty"),
        ((USER_PASSWORD,), "no answer"),
        (("tab\tin a password",) * 2, "cannot be typed"),
    ],
)
def test_refuses_a_wrong_new_password_before_a_change(
    run: Run, passwords: tuple[str, ...], message: str
) -> None:
    result = run(NEW_USER, *ALL_ANSWERS[:3], *passwords)

    assert result.returncode == 1
    assert message in result.stderr
    assert all("GET" in call["arguments"] for call in run.calls)


def test_no_curl_call_of_the_scripts_or_the_guide_reads_the_settings_of_the_user() -> None:
    """A settings file could switch the certificate check off, or write the passwords to a file."""
    calls = [
        (path.name, line.split("curl ", 1)[1])
        for path in [*SCRIPT.parent.rglob("*.sh"), GUIDE, GUIDE.with_name("keep-odd-alerts.md")]
        for line in path.read_text(encoding="utf-8").splitlines()
        if re.match(r"\s*(\} \| )?curl ", line)
    ]

    assert len(calls) >= 8
    assert [call for call in calls if not call[1].startswith("--disable ")] == []
    # A proxy would get the calls to the indexer. Only the download may use one.
    direct = [call for call in calls if "--location" not in call[1]]
    assert len(direct) == len(calls) - 1
    assert [call for call in direct if "--noproxy '*'" not in call[1]] == []
