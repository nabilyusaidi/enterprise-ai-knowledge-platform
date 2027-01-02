"""The connection to the Wazuh indexer, against a made-up server."""

import asyncio
import base64
import gzip
import json
import logging
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
import pytest
from pydantic import ValidationError

from knowledge_platform.core import RetrievalError, TemporaryRetrievalError
from knowledge_platform.packs.wazuh import (
    Indexer,
    IndexerSettings,
    IndexerSettingsError,
    LoginRefusedError,
    WazuhLogin,
    load_indexer_settings,
)
from knowledge_platform.packs.wazuh import indexer as indexer_module

pytestmark = pytest.mark.anyio

PASSWORD = "private-password"  # noqa: S105 - an invented one that must never be shown
SOURCE_TEXT = "private-log-line"
LOGIN = WazuhLogin(name="analyst", password=PASSWORD)
BODY = {"query": {"match_all": {}}, "size": 2}
type Reply = Callable[[httpx2.Request], httpx2.Response]


def settings(**changes: object) -> IndexerSettings:
    values = {
        "url": "https://indexer:9200",
        "instance": "lab",
        "certificate_authority": "ca.pem",
    }
    return IndexerSettings.model_validate(values | changes)


def answer(*hits: object, total: object = None, **changes: object) -> dict[str, object]:
    count = {"value": len(hits), "relation": "eq"} if total is None else total
    return {
        "took": 1,
        "timed_out": False,
        "_shards": {"total": 3, "successful": 3, "skipped": 0, "failed": 0},
        "hits": {"total": count, "max_score": None, "hits": list(hits)},
    } | changes


def hit(number: int = 1) -> dict[str, object]:
    return {"_index": "wazuh-alerts-4.x-2027.01.01", "_id": f"d{number}", "_source": {"id": "1"}}


def streamed(response: httpx2.Response) -> httpx2.Response:
    """The same answer, not read yet, as it comes from a real connection."""

    async def body() -> AsyncIterator[bytes]:
        yield response.content

    if not response.is_stream_consumed:
        return response
    return httpx2.Response(response.status_code, headers=response.headers, content=body())


def indexer_for(reply: Reply, **changes: object) -> Indexer:
    transport = httpx2.MockTransport(lambda request: streamed(reply(request)))
    return Indexer(settings(**changes), LOGIN, transport=transport)


def error_body(kind: str) -> dict[str, object]:
    cause = {"type": kind, "reason": f"{SOURCE_TEXT} {PASSWORD}"}
    return {"error": {"root_cause": [cause], **cause}, "status": 400}


def assert_shows_nothing_private(error: BaseException, logs: str) -> None:
    """`raise ... from None` only hides the first error, which still holds the request."""
    for private in (PASSWORD, SOURCE_TEXT, base64.b64encode(PASSWORD.encode()).decode()):
        assert private not in f"{error!r} {logs}"
    assert error.__cause__ is None
    assert error.__context__ is None


async def failure(reply: Reply, **changes: object) -> RetrievalError:
    async with indexer_for(reply, **changes) as indexer:
        with pytest.raises(RetrievalError) as caught:
            await indexer.search(BODY)
    return caught.value


async def test_sends_one_fixed_kind_of_request_with_the_login() -> None:
    requests: list[httpx2.Request] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(200, json=answer(hit(1), hit(2)))

    async with indexer_for(reply) as indexer:
        found = await indexer.search(BODY)

    (request,) = requests
    assert (request.method, request.url.host) == ("POST", "indexer")
    assert request.url.path == "/wazuh-alerts-*/_search"
    assert dict(request.url.params) == {
        "ignore_unavailable": "false",
        "allow_no_indices": "false",
        "expand_wildcards": "open,closed",
        "allow_partial_search_results": "false",
    }
    assert json.loads(request.content) == BODY | {"track_total_hits": True, "timeout": "9500ms"}
    login = base64.b64encode(f"analyst:{PASSWORD}".encode()).decode()
    assert request.headers["authorization"] == f"Basic {login}"
    assert request.headers["accept-encoding"] == "identity"
    assert (found.total, [item.id for item in found.hits]) == (2, ["d1", "d2"])


@pytest.mark.parametrize(
    ("status", "body", "temporary", "message"),
    [
        (401, {}, False, "refused the login"),
        (403, error_body("security_exception"), False, "may not read the alerts"),
        (404, error_body("index_not_found_exception"), False, "no alert index"),
        (400, error_body("index_closed_exception"), False, "index is closed"),
        (400, error_body("illegal_argument_exception"), False, "status 400"),
        (400, ["index_closed_exception"], False, "status 400"),
        (302, {}, False, "status 302"),
        (408, {}, True, "status 408"),
        (429, error_body("circuit_breaking_exception"), True, "status 429"),
        (500, {}, True, "status 500"),
        (503, {}, True, "status 503"),
    ],
)
async def test_each_refusal_is_a_clear_error(
    caplog: pytest.LogCaptureFixture, status: int, body: object, temporary: bool, message: str
) -> None:
    caplog.set_level(logging.DEBUG)
    headers = {"location": "https://elsewhere/"} if status == 302 else {}

    error = await failure(lambda _: httpx2.Response(status, json=body, headers=headers))

    assert isinstance(error, TemporaryRetrievalError) is temporary
    assert message in str(error)
    assert_shows_nothing_private(error, caplog.text)


async def test_a_login_refused_in_plain_text() -> None:
    error = await failure(lambda _: httpx2.Response(401, text="Unauthorized"))

    assert "refused the login" in str(error)


@pytest.mark.parametrize("status", [401, 403, 400, 500])
async def test_only_a_refused_login_has_its_own_error(status: int) -> None:
    told: list[str] = []
    transport = httpx2.MockTransport(lambda _: streamed(httpx2.Response(status, json={})))

    async with Indexer(
        settings(), LOGIN, transport=transport, on_login_refused=lambda: told.append("refused")
    ) as indexer:
        for ask in (lambda: indexer.search(BODY), indexer.check_login):
            # The checks on an alert catch this one.
            with pytest.raises(RetrievalError) as caught:
                await ask()
            assert isinstance(caught.value, LoginRefusedError) is (status == 401)

    assert told == (["refused"] * 2 if status == 401 else [])


async def test_a_login_is_checked_without_a_search() -> None:
    requests: list[httpx2.Request] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(200, json={"user_name": "analyst", "roles": []})

    async with indexer_for(reply) as indexer:
        await indexer.check_login()

    (request,) = requests
    assert (request.method, request.url.path) == ("GET", "/_plugins/_security/authinfo")
    assert (request.url.query, request.content) == (b"", b"")
    login = base64.b64encode(f"analyst:{PASSWORD}".encode()).decode()
    assert request.headers["authorization"] == f"Basic {login}"


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(200, content=b""),
        httpx2.Response(200, content=b"<html>"),
        httpx2.Response(200, content=b"[" * 100_000),
        httpx2.Response(200, json={}),
        # Another program, or a server that lets people in without a login.
        httpx2.Response(200, json={"user_name": "somebody else"}),
        httpx2.Response(302, headers={"location": "https://elsewhere/"}),
        httpx2.Response(403, json={}),
        httpx2.Response(404, json={}),
    ],
)
async def test_any_other_answer_does_not_accept_a_login(response: httpx2.Response) -> None:
    async with indexer_for(lambda _: response) as indexer:
        with pytest.raises(RetrievalError) as caught:
            await indexer.check_login()

    assert not isinstance(caught.value, LoginRefusedError)
    assert "alert" not in str(caught.value)
    assert_shows_nothing_private(caught.value, "")


INDEXER_VARIABLES = {
    "PACK_WAZUH__INDEXER_URL": "https://127.0.0.1:9200",
    "PACK_WAZUH__INDEXER_INSTANCE": "lab",
    "PACK_WAZUH__INDEXER_CERTIFICATE_AUTHORITY": "/certs/root-ca.pem",
}


def test_the_settings_come_from_the_environment() -> None:
    optional = {
        "PACK_WAZUH__INDEXER_SERVER_NAME": "wazuh.indexer",
        "PACK_WAZUH__INDEXER_TIMEOUT_SECONDS": "5",
    }

    assert load_indexer_settings(INDEXER_VARIABLES | optional) == IndexerSettings(
        url="https://127.0.0.1:9200",
        instance="lab",
        certificate_authority=Path("/certs/root-ca.pem"),
        server_name="wazuh.indexer",
        timeout_seconds=5,
    )


def test_without_any_setting_there_is_no_wazuh() -> None:
    assert load_indexer_settings({"PACK_WAZUH__INDEXER_URL": "", "OTHER": "x"}) is None


@pytest.mark.parametrize("variable", INDEXER_VARIABLES)
def test_a_missing_setting_is_named(variable: str) -> None:
    with pytest.raises(IndexerSettingsError, match=f"{variable}: Field required"):
        load_indexer_settings(INDEXER_VARIABLES | {variable: ""})


def test_a_wrong_address_is_named_without_its_password() -> None:
    wrong = INDEXER_VARIABLES | {"PACK_WAZUH__INDEXER_URL": f"https://a:{PASSWORD}@indexer"}

    with pytest.raises(IndexerSettingsError, match="PACK_WAZUH__INDEXER_URL") as caught:
        load_indexer_settings(wrong)

    assert_shows_nothing_private(caught.value, "")


@pytest.mark.parametrize(
    "changes",
    [
        {"timed_out": True},
        {"_shards": {"total": 3, "successful": 2, "skipped": 0, "failed": 1}},
    ],
)
async def test_a_partial_answer_with_status_200_is_an_error(changes: dict[str, object]) -> None:
    error = await failure(lambda _: httpx2.Response(200, json=answer(**changes)))

    assert isinstance(error, TemporaryRetrievalError)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>",
        b"[]",
        b"[" * 100_000,
        json.dumps({"hits": {}}).encode(),
        json.dumps(answer(total={"value": 1, "relation": "gte"})).encode(),
        json.dumps(answer(total={"value": True, "relation": "eq"})).encode(),
        json.dumps(answer(total={"value": -1, "relation": "eq"})).encode(),
        json.dumps(answer(timed_out="false")).encode(),
        json.dumps(answer({"_index": "a", "_id": "b"})).encode(),
        json.dumps(answer(hit(1), hit(2), hit(3))).encode(),
        json.dumps(answer({"private": SOURCE_TEXT})).encode(),
    ],
)
async def test_an_answer_that_cannot_be_read_is_an_error(body: bytes) -> None:
    error = await failure(lambda _: httpx2.Response(200, content=body))

    assert "cannot read" in str(error)
    assert_shows_nothing_private(error, "")


async def test_odd_values_in_one_alert_do_not_fail_the_whole_answer() -> None:
    """The writer of a log line can choose them, and could otherwise stop every search."""
    odd = b'{"_index":"a","_id":"b","_source":{"half":"\\ud800","big":' + b"9" * 5000 + b"}}"
    body = json.dumps(answer("odd", hit())).encode().replace(b'"odd"', odd)

    async with indexer_for(lambda _: httpx2.Response(200, content=body)) as indexer:
        found = await indexer.search(BODY)

    assert [item.id for item in found.hits] == ["b", "d1"]


async def test_a_large_answer_is_not_read_to_the_end() -> None:
    parts = 0

    async def body() -> AsyncIterator[bytes]:
        nonlocal parts
        for _ in range(100):
            parts += 1
            yield b" " * 1_000_000

    error = await failure(lambda _: httpx2.Response(200, content=body()))

    assert "too large" in str(error)
    assert parts <= 17


async def test_a_compressed_answer_is_refused() -> None:
    packed = gzip.compress(json.dumps(answer()).encode())
    headers = {"content-encoding": "gzip"}

    async def body() -> AsyncIterator[bytes]:
        yield packed

    error = await failure(lambda _: httpx2.Response(200, content=body(), headers=headers))

    assert "compressed" in str(error)


async def test_a_slow_answer_ends_at_the_time_limit(caplog: pytest.LogCaptureFixture) -> None:
    async def body() -> AsyncIterator[bytes]:
        # Never silent for long, so a limit on each read would not end it.
        while True:
            await asyncio.sleep(0.05)
            yield b" "

    error = await failure(lambda _: httpx2.Response(200, content=body()), timeout_seconds=1)

    assert isinstance(error, TemporaryRetrievalError)
    assert "within 1 second" in str(error)
    assert_shows_nothing_private(error, caplog.text)


@pytest.mark.parametrize(
    ("status", "temporary", "message"),
    [(200, True, "cannot be reached"), (401, False, "refused the login"), (500, True, "500")],
)
async def test_a_known_status_decides_when_the_answer_breaks_off(
    status: int, temporary: bool, message: str
) -> None:
    async def body() -> AsyncIterator[bytes]:
        yield b"{"
        raise httpx2.ReadError(PASSWORD)

    error = await failure(lambda _: httpx2.Response(status, content=body()))

    assert isinstance(error, TemporaryRetrievalError) is temporary
    assert message in str(error)
    assert_shows_nothing_private(error, "")


async def test_a_stopped_indexer_is_a_temporary_error() -> None:
    def refuse(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError(PASSWORD, request=request)

    error = await failure(refuse)

    assert isinstance(error, TemporaryRetrievalError)
    assert_shows_nothing_private(error, "")


async def test_an_answer_of_many_tiny_parts_is_refused_before_it_is_read() -> None:
    body = b'{"hits": [' + b"[]," * 600_000 + b"[]]}"

    error = await failure(lambda _: httpx2.Response(200, content=body))

    assert "too many parts" in str(error)


@pytest.mark.parametrize("item", ["1", "{}"])
def test_an_answer_full_of_wrong_items_does_not_fill_the_memory(item: str) -> None:
    """In a process of its own, because the peak of this one covers every test."""
    code = """
import sys
from pathlib import Path
from knowledge_platform.core import RetrievalError
from knowledge_platform.packs.wazuh.indexer import _read_answer
def peak():
    # Not getrusage: a new process starts there with the peak of the one that started it.
    lines = Path("/proc/self/status").read_text().splitlines()
    return next(int(line.split()[1]) for line in lines if line.startswith("VmHWM"))
before = peak()
try:
    _read_answer(sys.stdin.buffer.read())
except RetrievalError as error:
    print(error, (peak() - before) // 1024, sep="|")
"""
    items = ",".join([item] * (1_000_000 // (len(item) + 1)))
    body = json.dumps(answer("items")).replace('"items"', items)
    result = subprocess.run(  # noqa: S603 - runs the code above
        [sys.executable, "-c", code],
        input=body,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )

    message, megabytes = result.stdout.split("|")
    assert "cannot read" in message
    assert int(megabytes) < 50


# Texts that a machine's owner can write into a log, with many brackets or odd quotes.
@pytest.mark.parametrize("text", ["{", "[", '"[', '\\"{', "\\\\[", "\n{"])
async def test_brackets_in_a_log_line_are_not_parts(text: str) -> None:
    source = {"full_log": text * 600_000}
    body = answer(hit() | {"_source": source})

    async with indexer_for(lambda _: httpx2.Response(200, json=body)) as indexer:
        found = await indexer.search(BODY)

    assert found.hits[0].source == source


async def test_a_text_without_an_end_is_refused_quickly() -> None:
    body = b"[" * 600_000 + b'"' + b'\\"' * 100_000

    started = time.monotonic()
    error = await failure(lambda _: httpx2.Response(200, content=body))

    assert "too many parts" in str(error)
    assert time.monotonic() - started < 2


async def test_a_changed_request_does_not_change_the_check_of_its_answer() -> None:
    body = dict(BODY)

    def change(_: httpx2.Request) -> httpx2.Response:
        body["size"] = 0
        return httpx2.Response(200, json=answer(hit()))

    async with indexer_for(change) as indexer:
        assert (await indexer.search(body)).hits


async def test_the_text_of_an_error_is_not_read_to_the_end() -> None:
    parts = 0

    async def body() -> AsyncIterator[bytes]:
        nonlocal parts
        for _ in range(100):
            parts += 1
            yield b" " * 10_000

    error = await failure(lambda _: httpx2.Response(400, content=body()))

    assert "status 400" in str(error)
    assert parts <= 8


async def test_an_answer_is_read_in_another_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    threads = []
    read = indexer_module._read_answer
    monkeypatch.setattr(
        indexer_module,
        "_read_answer",
        lambda body: threads.append(threading.current_thread()) or read(body),
    )

    async with indexer_for(lambda _: httpx2.Response(200, json=answer())) as indexer:
        await indexer.search(BODY)

    assert threads
    assert threads[0] is not threading.main_thread()


# Texts that a JSON request, a terminal or an environment variable can deliver.
ODD_TEXTS = [
    "\ud800",
    "\udcff",
    "\x00",
    "\r\n",
    "\x7f",
    "é",
    "密码",
    "🔑",
    " ",
    ":",
    "%0a",
    "\u202e",
]


@pytest.mark.parametrize("odd", ODD_TEXTS)
@pytest.mark.parametrize("name", ["name", "password"])
def test_an_odd_login_works_or_is_refused_without_showing_it(name: str, odd: str) -> None:
    values = {"name": "analyst", "password": PASSWORD}
    values[name] += odd
    login = refusal = None
    try:
        login = WazuhLogin.model_validate(values)
    except ValidationError as error:
        refusal = f"{error!r} {error}"

    if login is None:
        assert PASSWORD not in refusal
        return
    transport = httpx2.MockTransport(lambda _: httpx2.Response(200))
    assert isinstance(Indexer(settings(), login, transport=transport), Indexer)


def test_the_password_is_not_shown() -> None:
    assert PASSWORD not in f"{LOGIN!r} {LOGIN} {LOGIN.model_dump_json()}"
    assert PASSWORD not in repr(indexer_for(lambda _: httpx2.Response(200)))


@pytest.mark.parametrize(
    "changes",
    [
        {"name": " "},
        # A colon ends the name in the header, so another name and password would be sent.
        {"name": "a:b"},
        {"password": ""},
    ],
)
def test_an_impossible_login_is_refused(changes: dict[str, str]) -> None:
    with pytest.raises(ValidationError) as caught:
        WazuhLogin.model_validate({"name": "analyst", "password": PASSWORD} | changes)

    assert PASSWORD not in str(caught.value)


@pytest.mark.parametrize(
    "changes",
    [
        {"url": "http://indexer:9200"},
        {"url": f"https://analyst:{PASSWORD}@indexer"},
        {"url": "https://indexer/path"},
        {"url": "https://indexer?a=b"},
        {"url": "https://indexer:99999"},
        {"url": "https://999.1.1.1"},
        {"instance": ""},
        {"instance": "x" * 64},
        {"server_name": ""},
        {"server_name": "a b"},
        {"timeout_seconds": 0},
        {"timeout_seconds": 61},
        {"timeout_seconds": "1e1"},
    ],
)
def test_a_wrong_setting_is_refused(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError) as caught:
        settings(**changes)

    assert PASSWORD not in str(caught.value)


def test_settings_have_safe_defaults() -> None:
    made = settings(url="https://127.0.0.1:9200/")

    assert (made.url, made.server_name, made.timeout_seconds) == (
        "https://127.0.0.1:9200",
        None,
        10,
    )


@pytest.mark.parametrize("content", [None, "not a certificate"])
def test_an_authority_that_cannot_be_read(tmp_path: Path, content: str | None) -> None:
    file = tmp_path / "ca.pem"
    if content is not None:
        file.write_text(content, encoding="utf-8")

    with pytest.raises(RetrievalError, match="certificate authority") as caught:
        Indexer(settings(certificate_authority=file), LOGIN)

    assert_shows_nothing_private(caught.value, "")


def _openssl(*arguments: object) -> None:
    subprocess.run(  # noqa: S603 - fixed arguments
        ["openssl", *map(str, arguments)],  # noqa: S607
        check=True,
        capture_output=True,
        timeout=30,
    )


def _make_authority(folder: Path, name: str) -> None:
    """Without the key usage extension, as Wazuh's certificate tool makes it."""
    config = folder / f"{name}.cnf"
    config.write_text(
        f"[req]\ndistinguished_name=n\nx509_extensions=e\nprompt=no\n[n]\nCN={name}\n"
        "[e]\nbasicConstraints=critical,CA:true\nsubjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    _openssl(
        *("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", 2, "-config", config),
        *("-keyout", folder / f"{name}.key", "-out", folder / f"{name}.pem"),
    )


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """An authority, a server certificate it signed for wazuh.indexer, and another authority."""
    folder = tmp_path_factory.mktemp("certificates")
    _make_authority(folder, "ca")
    _make_authority(folder, "other")
    extensions = folder / "server.ext"
    extensions.write_text(
        "subjectAltName=DNS:wazuh.indexer\nauthorityKeyIdentifier=keyid\n", encoding="utf-8"
    )
    _openssl(
        *("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=wazuh.indexer"),
        *("-keyout", folder / "server.key", "-out", folder / "server.csr"),
    )
    _openssl(
        *("x509", "-req", "-in", folder / "server.csr", "-days", 2, "-CAcreateserial"),
        *("-CA", folder / "ca.pem", "-CAkey", folder / "ca.key"),
        *("-extfile", extensions, "-out", folder / "server.pem"),
    )
    # The older way to name a server: only in the subject, with or without other names beside it.
    for name, other_names in (("no-names", ""), ("only-ip", "subjectAltName=IP:127.0.0.1\n")):
        extensions.write_text(f"{other_names}authorityKeyIdentifier=keyid\n", encoding="utf-8")
        _openssl(
            *("x509", "-req", "-in", folder / "server.csr", "-days", 2, "-CAcreateserial"),
            *("-CA", folder / "ca.pem", "-CAkey", folder / "ca.key"),
            *("-extfile", extensions, "-out", folder / f"{name}.pem"),
        )
    return folder


@asynccontextmanager
async def real_server(
    certificates: Path, certificate: str = "server", *, status_text: str = "OK"
) -> AsyncIterator[int]:
    """Answers each search over TLS. The total is the `size` of the request, after a delay."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificates / f"{certificate}.pem", certificates / "server.key")

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while head := await reader.readuntil(b"\r\n\r\n"):
                length = next(
                    int(line.split(b":")[1])
                    for line in head.split(b"\r\n")
                    if line.lower().startswith(b"content-length:")
                )
                size = json.loads(await reader.readexactly(length))["size"]
                await asyncio.sleep(0.2)
                body = json.dumps(answer(total={"value": size, "relation": "eq"})).encode()
                head = f"HTTP/1.1 200 {status_text}\r\ncontent-length: {len(body)}\r\n\r\n"
                writer.write(head.encode() + body)
                await writer.drain()
        except asyncio.IncompleteReadError, ConnectionError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()


def real_settings(certificates: Path, port: int, **changes: object) -> IndexerSettings:
    values = {
        "url": f"https://127.0.0.1:{port}",
        "certificate_authority": certificates / "ca.pem",
        "server_name": "wazuh.indexer",
    }
    return settings(**(values | changes))


async def test_accepts_the_kind_of_authority_that_wazuh_makes(certificates: Path) -> None:
    async with real_server(certificates) as port:
        # The control: with Python's own checks the same authority is refused.
        strict = ssl.create_default_context(cafile=certificates / "ca.pem")
        with pytest.raises(ssl.SSLCertVerificationError, match="key usage"):
            await asyncio.open_connection(
                "127.0.0.1", port, ssl=strict, server_hostname="wazuh.indexer"
            )

        async with Indexer(real_settings(certificates, port), LOGIN) as indexer:
            assert (await indexer.search({"size": 7})).total == 7


@pytest.mark.parametrize(
    "changes",
    [{"certificate_authority": "other.pem"}, {"server_name": None}, {"server_name": "x"}],
)
async def test_refuses_another_authority_or_name(
    certificates: Path, changes: dict[str, object]
) -> None:
    if "certificate_authority" in changes:
        changes = {"certificate_authority": certificates / "other.pem"}
    async with (
        real_server(certificates) as port,
        Indexer(real_settings(certificates, port, **changes), LOGIN) as indexer,
    ):
        with pytest.raises(RetrievalError, match="certificate") as caught:
            await indexer.search(BODY)

    assert not isinstance(caught.value, TemporaryRetrievalError)
    assert_shows_nothing_private(caught.value, "")


@pytest.mark.parametrize("certificate", ["no-names", "only-ip"])
async def test_refuses_a_name_that_is_only_in_the_subject(
    certificates: Path, certificate: str
) -> None:
    async with (
        real_server(certificates, certificate) as port,
        Indexer(real_settings(certificates, port), LOGIN) as indexer,
    ):
        with pytest.raises(RetrievalError, match="certificate"):
            await indexer.search(BODY)


async def test_the_environment_cannot_save_the_keys_of_the_connection(
    certificates: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    keys = tmp_path / "keys.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keys))

    async with (
        real_server(certificates) as port,
        Indexer(real_settings(certificates, port), LOGIN) as indexer,
    ):
        await indexer.search(BODY)

    assert not keys.exists() or not keys.read_text(encoding="utf-8")


async def test_a_proxy_from_the_environment_is_not_used(
    certificates: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("HTTPS_PROXY", "ALL_PROXY"):
        # Nothing listens there, so a search that uses it fails.
        monkeypatch.setenv(name, "http://127.0.0.1:1")
        monkeypatch.setenv(name.lower(), "http://127.0.0.1:1")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    async with (
        real_server(certificates) as port,
        Indexer(real_settings(certificates, port), LOGIN) as indexer,
    ):
        assert (await indexer.search({"size": 7})).total == 7


async def test_the_server_cannot_write_text_into_our_log(
    certificates: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    async with (
        real_server(certificates, status_text=SOURCE_TEXT) as port,
        Indexer(real_settings(certificates, port), LOGIN) as indexer,
    ):
        assert (await indexer.search({"size": 7})).total == 7

    assert SOURCE_TEXT not in caplog.text


async def test_searches_at_once_each_get_their_own_answer(certificates: Path) -> None:
    async with (
        real_server(certificates) as port,
        Indexer(real_settings(certificates, port), LOGIN) as indexer,
    ):
        found = await asyncio.gather(*(indexer.search({"size": size}) for size in range(5)))

    assert [item.total for item in found] == list(range(5))


async def test_works_after_a_search_is_cancelled_halfway(certificates: Path) -> None:
    async with (
        real_server(certificates) as port,
        Indexer(real_settings(certificates, port), LOGIN) as indexer,
    ):
        assert (await indexer.search({"size": 1})).total == 1
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.1):
                await indexer.search({"size": 2})

        assert (await indexer.search({"size": 3})).total == 3
