"""The command that tries the connection, run as the guide says, against the stand-in server."""

import os
import subprocess
import sys

import pytest
from model_stand_in import MODEL, VERSION, Reply, stand_in_server, statement, writes


def run_command(**settings: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - our own module
        [sys.executable, "-m", "knowledge_platform.agent.try_model"],
        env={"PATH": os.environ["PATH"]} | settings,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_it_shows_what_the_model_wrote() -> None:
    good = statement('The account "tomas" is an administrator of mail-01', "target")
    with stand_in_server(writes(good, statement("Nothing happened", "R1"))) as server:
        done = run_command(MODEL_URL=server.url, MODEL_NAME=MODEL, MODEL_VERSION=VERSION)

    assert done.returncode == 0, done.stderr
    # The text alone, so that it can be read or kept without the log.
    assert done.stdout == 'The model wrote: The account "tomas" is an administrator of mail-01\n'
    assert "tomas" not in done.stderr
    assert "The connection works. Statements removed by the checks: 1." in done.stderr


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"MODEL_URL": ""}, "MODEL_URL is missing"),
        ({"MODEL_URL": "http://10.20.30.40"}, "MODEL_URL: "),
        ({"MODEL_VERSION": "f" * 40}, "does not have this model in this version"),
        ({}, "status 400"),
    ],
)
def test_it_says_what_is_wrong(changes: dict[str, str], message: str) -> None:
    with stand_in_server(lambda _: Reply(400)) as server:
        settings = {"MODEL_URL": server.url, "MODEL_NAME": MODEL, "MODEL_VERSION": VERSION}
        done = run_command(**settings | changes)

    assert done.returncode == 1
    assert message in done.stderr
    assert done.stdout == ""
    assert "Traceback" not in done.stderr
