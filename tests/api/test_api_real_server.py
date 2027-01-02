"""The sign-in with the real server, started with the command of the image."""

import json
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPResponse
from pathlib import Path
from threading import Timer

import pytest
from fake_wazuh import wazuh_over_tls

DOCKERFILE = Path(__file__).parents[2] / "Dockerfile"
START_LIMIT_SECONDS = 30


def command_of_the_image() -> list[str]:
    (command,) = re.findall(r"^CMD (\[.*\])$", DOCKERFILE.read_text(encoding="utf-8"), re.M)
    return json.loads(command)


class Server:
    def __init__(self, port: int) -> None:
        self.port = port
        self.log = ""

    def sign_in(self, name: str, password: str, **headers: str) -> HTTPResponse:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request(
            "POST",
            "/sign-in",
            body=json.dumps({"name": name, "password": password}),
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{self.port}",
                **headers,
            },
        )
        answer = connection.getresponse()
        answer.read()
        connection.close()
        return answer


@contextmanager
def running(command: list[str], environment: dict[str, str]) -> Iterator[Server]:
    # As a module of this Python, because another uvicorn can be first on the PATH.
    command = [sys.executable, "-m", *command, "--host", "127.0.0.1", "--port", "0"]
    with subprocess.Popen(  # noqa: S603 - the command of our own image
        command,
        env={"PATH": os.environ["PATH"], "PYTHONUNBUFFERED": "1", **environment},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as process:
        # Without it, a server that never says it has started would hold up the tests for ever.
        stop = Timer(START_LIMIT_SECONDS, process.kill)
        stop.start()
        log = ""
        server = None
        try:
            while not (started := re.search(r"http://127\.0\.0\.1:(\d+)", log)):
                line = process.stdout.readline()
                assert line, f"the server stopped: {log}"
                log += line
            server = Server(int(started[1]))
            yield server
        finally:
            stop.cancel()
            process.terminate()
            log += process.communicate(timeout=10)[0]
            if server:
                server.log = log


def test_a_false_forwarded_address_does_not_get_past_the_limit(tmp_path: Path) -> None:
    password, wrong = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    command = command_of_the_image()
    assert "--no-proxy-headers" in command
    # Also for somebody who starts the server by hand and leaves the option out.
    without_option = [part for part in command if part != "--no-proxy-headers"]

    with wazuh_over_tls(tmp_path, {"anna": password}) as settings:
        for start, expected in (
            (command, [401] * 5 + [429] * 2),
            (without_option, [400] * 7),
        ):
            with running(start, settings) as server:
                right = server.sign_in("anna", password)
                answers = [
                    server.sign_in(
                        f"person{number}",
                        wrong,
                        **{"X-Forwarded-For": f"10.0.0.{number}:{number}"},
                    ).status
                    for number in range(1, 8)
                ]

            assert right.status == 204
            assert right.getheader("Set-Cookie", "").startswith("__Host-session=")
            assert answers == expected
            assert password not in server.log
            assert wrong not in server.log
            # The timer of the clean-up must not hold up or break the end.
            assert "Application shutdown complete." in server.log
            assert "Traceback" not in server.log


@pytest.mark.parametrize("proxy", ["", "192.0.2.9"])
def test_the_variable_of_uvicorn_does_not_open_a_way_around(tmp_path: Path, proxy: str) -> None:
    with wazuh_over_tls(tmp_path, {}) as settings:
        environment = settings | {"FORWARDED_ALLOW_IPS": "*", "API_TRUSTED_PROXIES": proxy}
        with running(command_of_the_image(), environment) as server:
            answers = [
                server.sign_in(
                    f"person{number}", "wrong", **{"X-Forwarded-For": f"10.0.0.{number}"}
                ).status
                for number in range(1, 7)
            ]

    assert answers == [401] * 5 + [429]
