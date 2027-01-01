"""Backs up and restores real database servers, made for these tests and removed afterwards.

The tests of failures and settings use a stand-in for Docker.
"""

import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql

from knowledge_platform.storage import DatabaseAccount, DatabaseSettings, metadata
from knowledge_platform.storage.migrate import migrate

DEPLOY_FOLDER = Path(__file__).parents[1] / "deploy" / "platform"
COMMAND_TIMEOUT_SECONDS = 120
STEP_LIMIT_SECONDS = 30
PRIVATE_FILE = 0o600
PRIVATE_FOLDER = 0o700
BACKUP_NAME = re.compile(r"knowledge-\d{8}T\d{6}Z\.dump")
# A value as it could stand in a log line. It must be in the restored rows and nowhere else.
STORED_TEXT = "tab\t, line\nbreak, \\. and 'quotes' – ünï"
ROWS = (
    "INSERT INTO connector_positions (source, instance, cursor) VALUES ('wazuh', 'lab', 'c-1')",
    "INSERT INTO jobs (kind, key, payload, max_attempts) VALUES ('sync', 'k', '{\"a\": 1}', 3)",
    "INSERT INTO action_cases (case_id, source, instance, action, approval, reason, citations,"
    " access_labels) VALUES ('case-1', 'wazuh', 'lab', 'open_ticket', 'before', 'why', '[]',"
    " '{soc}')",
    "INSERT INTO action_log (case_id, step, event, at, comment, status)"
    " VALUES ('case-1', 1, 'proposed', now(), '', 'waiting_for_approval')",
    "INSERT INTO records (source, instance, source_id, kind, title, access_label, fields,"
    " content_hash) VALUES ('wazuh', 'lab', 'r-1', 'alert', %(text)s, 'soc', '{\"level\": 5}',"
    " '\\x00ff')",
    "INSERT INTO documents (source, instance, source_id, kind, title, access_label, updated_at,"
    " text, metadata, content_hash, chunks_hash)"
    " VALUES ('wazuh', 'lab', 'd-1', 'runbook', 't', 'soc', now(), %(text)s, '{}', '\\x01',"
    " '\\x02')",
    "INSERT INTO chunks (document_id, passage, section, text, embedding, embedding_model,"
    " splitting_version) SELECT id, 0, 'A > B', 'x',"
    " ('[' || repeat('2.5,', 1023) || '-3]')::vector, 'model', '1' FROM documents",
    "INSERT INTO saved_evidence (id, copy_json, copy_hash, source_hash, read_at)"
    " VALUES (gen_random_uuid(), %(text)s, sha256('copy'), sha256('source'), now())",
)


@dataclass(frozen=True)
class Server:
    """One database server in a Docker Compose project of its own."""

    environment: Mapping[str, str]
    passwords: Mapping[str, str]
    port: int

    def run(
        self, *command: str, check: bool = True, **environment: str
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(  # noqa: S603 - runs only the commands in this file
            command,
            cwd=DEPLOY_FOLDER,
            env={**self.environment, **environment},
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
        assert not check or result.returncode == 0, result.stdout + result.stderr
        return result

    def back_up(self, folder: Path) -> Path:
        self.run(str(DEPLOY_FOLDER / "backup.sh"), BACKUP_FOLDER=str(folder))
        return max(folder.glob("*.dump"))

    def restore(self, backup: Path, *, check: bool = True) -> subprocess.CompletedProcess[str]:
        return self.run(str(DEPLOY_FOLDER / "restore.sh"), str(backup), check=check)

    def admin_sql(self, *statements: str) -> str:
        commands = [f"--command={statement}" for statement in statements]
        return self.run(
            *("docker", "compose", "exec", "-T", "database", "psql", "--username=postgres"),
            *("--dbname=knowledge", "--no-align", "--tuples-only", "--set=ON_ERROR_STOP=1"),
            *commands,
        ).stdout

    def connect(self, account: DatabaseAccount) -> psycopg.Connection:
        return psycopg.connect(
            host="127.0.0.1",
            port=self.port,
            dbname="knowledge",
            user=account,
            password=self.passwords[account],
            connect_timeout=5,
        )

    def settings(self) -> DatabaseSettings:
        return DatabaseSettings.model_validate(
            {
                "host": "127.0.0.1",
                "port": self.port,
                "name": "knowledge",
                "account": DatabaseAccount.OWNER,
                "password": self.passwords[DatabaseAccount.OWNER],
                "ssl_mode": "disable",
            }
        )

    def everything(self) -> str:
        """All tables, rows, owners and rights as SQL, also those of the database itself."""
        return self.run(
            *("docker", "compose", "exec", "-T", "database", "pg_dump", "--username=postgres"),
            *("--dbname=knowledge", "--create", "--restrict-key=test"),
        ).stdout


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _answers(docker: str) -> bool:
    command = [docker, "info"]
    return subprocess.run(command, capture_output=True, timeout=30, check=False).returncode == 0  # noqa: S603


@contextmanager
def _new_server() -> Iterator[Server]:
    docker = shutil.which("docker")
    if docker is None or not _answers(docker):
        reason = "Docker is not running"
        if os.environ.get("CI"):
            pytest.fail(reason)
        pytest.skip(reason)
    port = _free_port()
    admin, owner, app = (secrets.token_hex(24) for _ in range(3))
    server = Server(
        environment={
            "PATH": os.environ["PATH"],
            "HOME": os.environ["HOME"],
            # Without this, Compose would also read the settings of the real database.
            "COMPOSE_DISABLE_ENV_FILE": "1",
            "COMPOSE_PROJECT_NAME": f"ekp-test-{uuid4().hex[:12]}",
            "DATABASE_PORT": str(port),
            "DATABASE_ADMIN_PASSWORD": admin,
            "DATABASE_OWNER_PASSWORD": owner,
            "DATABASE_APP_PASSWORD": app,
        },
        passwords={"postgres": admin, DatabaseAccount.OWNER: owner, DatabaseAccount.APP: app},
        port=port,
    )
    try:
        server.run("docker", "compose", "up", "--detach", "--wait", "--wait-timeout", "90")
        yield server
    finally:
        server.run("docker", "compose", "down", "--volumes", "--timeout", "5")


@pytest.fixture(scope="module")
def filled_server() -> Iterator[Server]:
    """A server with every migration and at least one row in every table."""
    with _new_server() as server:
        migrate(server.settings())
        with server.connect(DatabaseAccount.APP) as connection:
            for statement in ROWS:
                connection.execute(statement, {"text": STORED_TEXT})
        yield server


@pytest.fixture(scope="module")
def second_server() -> Iterator[Server]:
    with _new_server() as server:
        yield server


def _empty(server: Server) -> None:
    server.run(
        *("docker", "compose", "exec", "-T", "database", "psql", "--username=postgres"),
        "--command=DROP DATABASE IF EXISTS knowledge WITH (FORCE)",
        "--command=CREATE DATABASE knowledge OWNER knowledge_owner",
    )


@pytest.fixture
def empty_server(second_server: Server) -> Server:
    """A server as it is after the setup, without any table."""
    _empty(second_server)
    return second_server


@pytest.fixture(scope="module")
def backup(filled_server: Server, tmp_path_factory: pytest.TempPathFactory) -> Path:
    return filled_server.back_up(tmp_path_factory.mktemp("backup") / "backups")


def test_a_restored_server_is_the_same(
    filled_server: Server, empty_server: Server, backup: Path
) -> None:
    empty_server.restore(backup)

    assert empty_server.everything() == filled_server.everything()
    with empty_server.connect(DatabaseAccount.OWNER) as connection:
        for table in metadata.sorted_tables:
            query = sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table.name))
            row = connection.execute(query).fetchone()
            assert row is not None
            assert row[0] > 0, f"add a row for {table.name} to ROWS"
        assert connection.execute("SELECT title FROM records").fetchone() == (STORED_TEXT,)


def test_the_restored_accounts_have_the_same_rights(empty_server: Server, backup: Path) -> None:
    empty_server.restore(backup)

    # Works: the rights, the trigger and the numbering came back.
    with empty_server.connect(DatabaseAccount.APP) as app:
        app.execute("UPDATE records SET title = 'new' WHERE source_id = 'r-1'")
        app.execute(
            "INSERT INTO action_log (case_id, step, event, at, comment, status)"
            " VALUES ('case-1', 2, 'approved', now(), '', 'approved')"
        )
        app.execute(
            "INSERT INTO jobs (kind, key, payload, max_attempts) VALUES ('sync', 'k2', '{}', 3)"
        )
    for refused in (
        "UPDATE records SET source = 'other'",
        "INSERT INTO jobs (kind, key, payload, max_attempts, status)"
        " VALUES ('sync', 'k3', '{}', 3, 'failed')",
        "DELETE FROM action_log",
        "DROP TABLE records",
        "CREATE TABLE mine (id int)",
        "CREATE TEMPORARY TABLE mine (id int)",
    ):
        with (
            empty_server.connect(DatabaseAccount.APP) as app,
            pytest.raises(psycopg.errors.InsufficientPrivilege),
        ):
            app.execute(refused)
    # Who may connect belongs to the database, which a plain restore leaves out.
    open_to_everyone = (
        "SELECT count(*) FROM pg_database, aclexplode(coalesce(datacl, acldefault('d', datdba)))"
        " WHERE grantee = 0 AND datname = 'knowledge'"
    )
    assert empty_server.admin_sql(open_to_everyone).strip() == "0"
    # The owner can still run the migrations.
    migrate(empty_server.settings())


def test_the_file_is_private_and_holds_no_password(filled_server: Server, tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    result = filled_server.run(str(DEPLOY_FOLDER / "backup.sh"), BACKUP_FOLDER=str(folder))

    (file,) = folder.iterdir()
    assert BACKUP_NAME.fullmatch(file.name)
    assert file.stat().st_mode & 0o777 == PRIVATE_FILE
    assert folder.stat().st_mode & 0o777 == PRIVATE_FOLDER
    # As SQL, because the file itself is compressed.
    with file.open("rb") as content:
        script = subprocess.run(
            ["docker", "compose", "exec", "-T", "database", "pg_restore", "--create", "-f", "-"],  # noqa: S607
            cwd=DEPLOY_FOLDER,
            env=dict(filled_server.environment),
            stdin=content,
            capture_output=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=True,
        ).stdout.decode()
    assert "CREATE TABLE public.records" in script
    assert "SCRAM-SHA-256" not in script
    for password in filled_server.passwords.values():
        assert password not in script + result.stdout + result.stderr


def test_a_backup_leaves_out_what_is_not_saved_yet(
    filled_server: Server, empty_server: Server, tmp_path: Path
) -> None:
    with filled_server.connect(DatabaseAccount.APP) as writer:
        writer.execute("UPDATE records SET title = 'half done'")
        file = filled_server.back_up(tmp_path / "backups")
        writer.rollback()

    empty_server.restore(file)

    assert "half done" not in empty_server.everything()


def test_refuses_a_database_with_tables_and_says_how_to_go_on(
    empty_server: Server, backup: Path
) -> None:
    empty_server.admin_sql("CREATE TABLE precious (id int)")

    result = empty_server.restore(backup, check=False)

    assert result.returncode == 1
    assert "already has tables" in result.stderr
    assert empty_server.admin_sql("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
    # The advice must work in the state the failure leaves.
    advice = result.stderr.strip().splitlines()[-1].strip()
    (aside,) = re.findall(r"knowledge_old_\d{8}_\d{6}", advice)
    empty_server.run("bash", "-c", advice)
    empty_server.restore(backup)
    kept = ("docker", "compose", "exec", "-T", "database", "psql", "--username=postgres")
    empty_server.run(*kept, f"--dbname={aside}", "--command=TABLE precious")
    empty_server.run(*kept, f"--command=DROP DATABASE {aside}")


def test_a_failed_restore_leaves_nothing_behind(empty_server: Server, backup: Path) -> None:
    # Takes the name of an index, and those are made after the tables and the rows.
    empty_server.admin_sql("CREATE TYPE pk_records AS (x int)")

    result = empty_server.restore(backup, check=False)

    assert result.returncode == 1
    assert "still empty" in result.stderr
    assert "pg_restore: error" in result.stderr
    assert STORED_TEXT.splitlines()[0] not in result.stderr
    count = "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
    assert empty_server.admin_sql(count).strip() == "0"
    empty_server.admin_sql("DROP TYPE pk_records")
    empty_server.restore(backup)


def test_a_restore_that_is_stopped_saves_nothing_later(empty_server: Server, backup: Path) -> None:
    waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
    with empty_server.connect(DatabaseAccount.OWNER) as holder:
        # The restore reads the whole file, and then waits here for the name of an index.
        holder.execute("CREATE TYPE public.pk_records AS (x int)")
        running = subprocess.Popen(  # noqa: S603 - runs only the script in this repository
            [str(DEPLOY_FOLDER / "restore.sh"), str(backup)],
            env=dict(empty_server.environment),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + STEP_LIMIT_SECONDS
            while empty_server.admin_sql(waiting).strip() == "0":
                assert running.poll() is None, "the restore ended before it could be stopped"
                assert time.monotonic() < deadline, "the restore never waited"
            # The same as Ctrl+C, which reaches every command of the script.
            os.killpg(running.pid, signal.SIGINT)
            assert running.wait(STEP_LIMIT_SECONDS) != 0
        finally:
            running.kill()
        holder.rollback()

    time.sleep(2)  # Long enough for a restore that is still running to finish.
    count = "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
    assert empty_server.admin_sql(count).strip() == "0"


def test_a_damaged_backup_changes_nothing(
    empty_server: Server, backup: Path, tmp_path: Path
) -> None:
    damaged = tmp_path / "damaged.dump"
    damaged.write_bytes(backup.read_bytes()[:-500])

    result = empty_server.restore(damaged, check=False)

    assert result.returncode == 1
    count = "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'"
    assert empty_server.admin_sql(count).strip() == "0"


def test_code_in_a_backup_does_not_run_as_the_administrator(
    empty_server: Server, tmp_path: Path
) -> None:
    migrate(empty_server.settings())
    with empty_server.connect(DatabaseAccount.OWNER) as owner:
        owner.execute(
            "CREATE FUNCTION not_the_administrator() RETURNS boolean LANGUAGE sql"
            " AS $$ SELECT current_user <> 'postgres' $$"
        )
        owner.execute("CREATE TABLE checked (id int CHECK (public.not_the_administrator()))")
        owner.execute("INSERT INTO checked VALUES (1)")
    file = empty_server.back_up(tmp_path / "backups")
    _empty(empty_server)

    empty_server.restore(file)

    assert empty_server.admin_sql("SELECT id FROM checked").strip() == "1"


def test_text_in_a_backup_gives_no_rights(empty_server: Server, tmp_path: Path) -> None:
    migrate(empty_server.settings())
    with empty_server.connect(DatabaseAccount.OWNER) as owner:
        owner.execute(
            "COMMENT ON TABLE records IS"
            " 'x\nGRANT CREATE ON DATABASE knowledge TO knowledge_app;\ny'"
        )
    file = empty_server.back_up(tmp_path / "backups")
    _empty(empty_server)

    empty_server.restore(file)

    may_create = "SELECT has_database_privilege('knowledge_app', 'knowledge', 'CREATE')"
    assert empty_server.admin_sql(may_create).strip() == "f"
    # The comment itself came back, so the restore did read it.
    assert "GRANT CREATE" in empty_server.admin_sql("SELECT obj_description('records'::regclass)")


def test_a_database_without_rows_does_not_push_out_good_backups(
    filled_server: Server, empty_server: Server, tmp_path: Path
) -> None:
    migrate(empty_server.settings())
    results = []
    for server, folder in ((empty_server, tmp_path / "empty"), (filled_server, tmp_path / "full")):
        folder.mkdir(PRIVATE_FOLDER)
        (folder / "knowledge-20260101T000000Z.dump").touch()
        result = server.run(
            str(DEPLOY_FOLDER / "backup.sh"), BACKUP_FOLDER=str(folder), BACKUP_KEEP="1"
        )
        results.append((len(list(folder.iterdir())), "holds no rows" in result.stderr))

    assert results == [(2, True), (1, False)]


@pytest.mark.parametrize("mode", [0o620, 0o602], ids=["group", "everyone"])
def test_refuses_a_file_that_others_can_change(tmp_path: Path, mode: int) -> None:
    file = tmp_path / "knowledge.dump"
    file.touch()
    file.chmod(mode)

    # The file is checked before Docker is used, so this needs no server.
    result = subprocess.run(  # noqa: S603 - runs only the script in this repository
        [str(DEPLOY_FOLDER / "restore.sh"), str(file)],
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
        env={"PATH": os.environ["PATH"], "COMPOSE_DISABLE_ENV_FILE": "1"},
    )

    assert result.returncode == 1
    assert "must be your own file" in result.stderr


def test_does_not_back_up_an_empty_database(empty_server: Server, tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    result = empty_server.run(
        str(DEPLOY_FOLDER / "backup.sh"), check=False, BACKUP_FOLDER=str(folder)
    )

    assert result.returncode == 1
    assert "no tables" in result.stderr
    assert not folder.exists()


# The tests below use a stand-in for Docker, which can fail in every way on demand.


def run_backup(
    tmp_path: Path,
    folder: Path,
    *,
    pg_dump: str = "echo data",
    check: str = "exit 0",
    content: str = "7|t",
    **more: str,
) -> subprocess.CompletedProcess[str]:
    commands = tmp_path / "bin"
    commands.mkdir(exist_ok=True)
    docker = commands / "docker"
    docker.write_text(
        "#!/usr/bin/env bash\n"
        'case "$*" in\n'
        "  *pg_isready*) exit 0 ;;\n"
        f"  *psql*) echo '{content}' ;;\n"
        f"  *pg_dump*) {pg_dump} ;;\n"
        f"  *pg_restore*) cat >/dev/null; {check} ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    docker.chmod(0o700)
    return subprocess.run(  # noqa: S603 - runs only the script in this repository
        [str(DEPLOY_FOLDER / "backup.sh")],
        capture_output=True,
        text=True,
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
        env={"PATH": f"{commands}:{os.environ['PATH']}", "BACKUP_FOLDER": str(folder), **more},
    )


@pytest.mark.parametrize(
    "failure",
    [
        {"pg_dump": "echo half; echo 'pg_dump: error: gone' >&2; echo 'a stored row' >&2; exit 1"},
        {"check": "echo 'pg_restore: error: gone' >&2; echo 'a stored row' >&2; exit 1"},
    ],
    ids=["copying", "reading back"],
)
def test_a_failed_backup_leaves_no_file_and_keeps_the_old_ones(
    tmp_path: Path, failure: dict[str, str]
) -> None:
    folder = tmp_path / "backups"
    folder.mkdir(PRIVATE_FOLDER)
    old = [folder / f"knowledge-2026010{day}T000000Z.dump" for day in (1, 2, 3)]
    for file in old:
        file.touch()

    result = run_backup(tmp_path, folder, BACKUP_KEEP="1", **failure)

    assert result.returncode == 1
    assert "Backup failed" in result.stderr
    assert "error: gone" in result.stderr
    assert "a stored row" not in result.stderr
    assert sorted(folder.iterdir()) == old


def test_removes_only_the_oldest_backups(tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    folder.mkdir(PRIVATE_FOLDER)
    old = [folder / f"knowledge-2026010{day}T000000Z.dump" for day in (1, 2, 3)]
    others = [folder / name for name in ("knowledge-before-upgrade.dump", "notes.txt")]
    leftover = folder / ".knowledge-abcdefgh.partial"
    for file in (*old, *others, leftover):
        file.touch()

    result = run_backup(tmp_path, folder, BACKUP_KEEP="2")

    assert result.returncode == 0, result.stderr
    left = set(folder.iterdir())
    assert left > {old[2], *others}
    assert not left & {*old[:2], leftover}
    assert len(left) == 4


def test_a_much_smaller_backup_does_not_push_out_the_larger_ones(tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    folder.mkdir(PRIVATE_FOLDER)
    large, small = (folder / f"knowledge-2026010{day}T000000Z.dump" for day in (1, 2))
    large.write_text("x" * 100)
    # The second small one in a row must not count as normal either.
    small.write_text("x" * 10)

    result = run_backup(tmp_path, folder, pg_dump="printf 1234567890", BACKUP_KEEP="1")

    assert result.returncode == 0, result.stderr
    assert "less than half the size" in result.stderr
    assert len(list(folder.iterdir())) == 3


def test_wrong_dates_in_names_do_not_push_out_newer_backups(tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    folder.mkdir(PRIVATE_FOLDER)
    # Made in this order, the first two while the clock was wrong.
    names = ("29990101", "29990102", "20260101", "20260102")
    made = [folder / f"knowledge-{name}T000000Z.dump" for name in names]
    for age, file in enumerate(reversed(made), start=1):
        file.touch()
        os.utime(file, (time.time() - age * 60,) * 2)

    result = run_backup(tmp_path, folder, BACKUP_KEEP="3")

    assert result.returncode == 0, result.stderr
    left = set(folder.iterdir())
    assert len(left) == 3
    assert left > set(made[2:])


@pytest.mark.parametrize(
    ("failure", "said", "not_said"),
    [
        ("exit 124", "Raise BACKUP_TIME_LIMIT_SECONDS", "disk"),
        ("exit 137", "Raise BACKUP_TIME_LIMIT_SECONDS", "disk"),
        ("echo 'Error response from daemon: gone' >&2; exit 1", "from daemon: gone", "limit"),
    ],
    ids=["time limit", "killed", "docker"],
)
def test_a_failure_outside_the_database_is_named(
    tmp_path: Path, failure: str, said: str, not_said: str
) -> None:
    for step in ("pg_dump", "check"):
        result = run_backup(tmp_path, tmp_path / "backups", **{step: failure})

        assert result.returncode == 1
        assert said in result.stderr
        assert not_said not in result.stderr
        assert "cannot be read back" not in result.stderr


def test_keeps_the_new_backup_when_the_clock_was_set_back(tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    folder.mkdir(PRIVATE_FOLDER)
    from_the_future = folder / "knowledge-29990101T000000Z.dump"
    from_the_future.touch()

    result = run_backup(tmp_path, folder, BACKUP_KEEP="1")

    assert result.returncode == 0, result.stderr
    (left,) = folder.iterdir()
    assert left != from_the_future


@pytest.mark.parametrize(
    ("name", "value"),
    [
        *(("BACKUP_KEEP", value) for value in ("0", "1001", "-1", "1e3", "abc")),
        *(("BACKUP_TIME_LIMIT_SECONDS", value) for value in ("0", "86401", "1.5")),
    ],
)
def test_refuses_a_setting_out_of_range(tmp_path: Path, name: str, value: str) -> None:
    folder = tmp_path / "backups"

    result = run_backup(tmp_path, folder, **{name: value})

    assert result.returncode == 1
    assert f"{name} must be a whole number" in result.stderr
    assert not folder.exists()


def test_refuses_a_folder_that_others_can_read(tmp_path: Path) -> None:
    folder = tmp_path / "shared"
    folder.mkdir()
    folder.chmod(0o755)

    result = run_backup(tmp_path, folder)

    assert result.returncode == 1
    assert f"chmod 700 '{folder}'" in result.stderr
    assert not list(folder.iterdir())


def test_accepts_a_private_folder_below_a_group_folder(tmp_path: Path) -> None:
    folder = tmp_path / "backups"
    folder.mkdir()
    folder.chmod(0o2700)

    assert run_backup(tmp_path, folder).returncode == 0


def test_the_limits_reach_the_command_in_the_container(tmp_path: Path) -> None:
    calls = tmp_path / "calls"
    note = f'echo "$*" >>{json.dumps(str(calls))}; echo data'

    result = run_backup(
        tmp_path, tmp_path / "backups", pg_dump=note, BACKUP_TIME_LIMIT_SECONDS="77"
    )

    assert result.returncode == 0, result.stderr
    assert "timeout --kill-after=5 77 pg_dump" in calls.read_text(encoding="utf-8")
