"""Alerts with a very long value or one of the wrong type, on a real Wazuh indexer.

Start the indexer with deploy/wazuh/test-indexer/start.sh, as for test_wazuh_live_search.py.
"""

import json
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest
from test_wazuh_live_search import STORED
from wazuh_indexer import (
    INDEX_START,
    KEEP_ODD_ALERTS,
    PIPELINE,
    PIPELINE_OF_WAZUH,
    WazuhIndexer,
    keep_odd_alerts,
    load_script,
    open_test_indexer,
)
from wazuh_samples import RAW_ALERTS

from knowledge_platform.core import RecordQuery
from knowledge_platform.packs.wazuh import AlertSearch

script = load_script(KEEP_ODD_ALERTS)

OURS = script.OUR_TEMPLATE
LIMIT_BYTES = 32_766
KEY = "\N{KEY}"  # 4 bytes, and counted as two characters
WIDE = "\N{CJK UNIFIED IDEOGRAPH-5BC6}"  # 3 bytes
TOO_LONG = "x" * (LIMIT_BYTES + 1)
# Path of the field, and a value that the indexer refuses without the extra rules.
ODD_VALUES = [
    ("data.srcuser", TOO_LONG),
    ("data.url", TOO_LONG),
    ("syscheck.path", "/srv/" + TOO_LONG),
    ("previous_output", TOO_LONG),
    ("rule.groups", ["sshd", TOO_LONG]),
    ("data.unknown.deep", TOO_LONG),
    ("data.srcuser", WIDE * (script.MAX_CHARACTERS + 1)),
    ("data.srcuser", KEY * 8192),
    ("data.port.local_ip", "a-host-name"),
    ("syscheck.size_after", "many"),
    ("syscheck.mtime_after", "yesterday"),
    ("rule.firedtimes", "often"),
    ("GeoLocation.location", "nowhere"),
]


# Without an indexer


def test_adds_a_rule_to_each_field_that_needs_one() -> None:
    fields = {
        "timestamp": {"type": "date"},
        "full_log": {"type": "text"},
        "location": {"type": "keyword"},
        "short": {"type": "keyword", "ignore_above": 256},
        "note": {"properties": {"text": {"type": "text"}}},
        "data": {
            "properties": {
                "timestamp": {"type": "date", "format": "date_optional_time"},
                "port": {"type": "long"},
            }
        },
    }

    assert script.tolerant_fields(fields) == {
        "location": {"type": "keyword", "ignore_above": 10_922},
        "short": {"type": "keyword", "ignore_above": 256},
        "data": {
            "properties": {
                "timestamp": {
                    "type": "date",
                    "format": "date_optional_time",
                    "ignore_malformed": True,
                },
                "port": {"type": "long", "ignore_malformed": True},
            }
        },
    }


def test_the_longest_text_that_is_kept_fits_the_limit_of_the_indexer() -> None:
    assert len((WIDE * script.MAX_CHARACTERS).encode()) <= LIMIT_BYTES


def test_a_refused_change_names_only_the_kind_of_error() -> None:
    answer = {"error": {"type": "mapper_parsing_exception", "reason": "private value"}}
    server = httpx2.MockTransport(lambda _: httpx2.Response(400, json=answer))

    with (
        httpx2.Client(base_url="https://indexer", transport=server) as client,
        pytest.raises(script.StopError) as caught,
    ):
        script.call(client, "PUT", "/x", {})

    assert "mapper_parsing_exception" in str(caught.value)
    assert "private value" not in str(caught.value)


@pytest.mark.parametrize(
    "answer",
    [
        httpx2.Response(200, content=b"\xff\xfe"),
        httpx2.Response(200, text="<html>"),
        httpx2.Response(200, json=[]),
        httpx2.Response(200, json={"wazuh": {}}),
        httpx2.Response(200, json={"wazuh": {"index_patterns": [], "mappings": []}}),
    ],
)
def test_an_answer_of_something_else_is_a_clear_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], answer: httpx2.Response
) -> None:
    client = httpx2.Client(
        base_url="https://indexer", transport=httpx2.MockTransport(lambda _: answer)
    )
    monkeypatch.setattr(script, "connect", lambda _: client)
    monkeypatch.setattr(script, "read_password", lambda: "invented")

    assert script.main() == 1
    assert "Check" in capsys.readouterr().err


def test_a_rule_of_somebody_else_keeps_all_its_fields() -> None:
    inner = {"a": {"type": "text"}, "b": {"type": "long"}}
    rule = {"theirs": {"match": "x*", "mapping": {"dynamic": False, "properties": inner}}}

    (kept, *_) = script.rules_for_new_fields([rule])

    changed = inner | {"b": {"type": "long", "ignore_malformed": True}}
    mapping = {"dynamic": False, "properties": changed}
    assert kept == {"theirs": {"match": "x*", "mapping": mapping}}


def test_a_fixed_field_inside_something_that_is_no_group_is_reported() -> None:
    fields = {"syscheck": {"type": "keyword"}}

    after = script.with_fixed_fields(fields)

    assert after["syscheck"] == fields["syscheck"]
    assert script.wrong_fixed_fields(after) == ["syscheck.changed_attributes"]


def test_a_refused_change_of_the_newest_index_is_a_clear_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    template = {"index_patterns": ["wazuh-alerts-4.x-*"], "mappings": {"properties": {}}}
    index = f"{INDEX_START}2027.01.01"
    answers = {
        "/_template": {"wazuh": template},
        "/_template/wazuh": {"wazuh": template},
        script.WAZUH_PIPELINES: {"filebeat-7.10.2-wazuh-alerts-pipeline": {"processors": []}},
        "/wazuh-alerts-4.x-*/_mapping": {index: {"mappings": {"properties": {}}}},
    }

    def reply(request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if request.method == "PUT" and path.endswith("/_mapping"):
            return httpx2.Response(400, json={"error": {"type": "illegal_argument_exception"}})
        return httpx2.Response(200, json=answers.get(path, {}))

    client = httpx2.Client(base_url="https://indexer", transport=httpx2.MockTransport(reply))
    monkeypatch.setattr(script, "connect", lambda _: client)
    monkeypatch.setattr(script, "read_password", lambda: "invented")

    assert script.main() == 1
    error = capsys.readouterr().err
    assert f"/{index}/_mapping: status 400, illegal_argument_exception" in error
    assert "rules for new indexes are in place already" in error


@pytest.mark.parametrize("end", [EOFError, KeyboardInterrupt])
def test_ending_it_at_the_password_is_a_clear_message(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], end: type[BaseException]
) -> None:
    def ended(_: str) -> str:
        raise end

    monkeypatch.setattr(script.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr(script, "getpass", ended)

    assert script.main() == 1
    assert "Run this again" in capsys.readouterr().err


# On the indexer


@pytest.fixture(scope="module")
def wazuh() -> Iterator[WazuhIndexer]:
    indexer = open_test_indexer()
    indexer.wait_until_ready()
    indexer.remove_all_alerts()
    indexer.reset_pipeline()
    yield indexer
    # The other tests run with the rules, as the lab does.
    assert keep_odd_alerts(indexer).returncode == 0


@pytest.fixture
def without_rules(wazuh: WazuhIndexer) -> None:
    wazuh.raw("admin", "DELETE", OURS)
    wazuh.reset_pipeline()


@pytest.fixture
def with_rules(wazuh: WazuhIndexer) -> None:
    result = keep_odd_alerts(wazuh)
    assert result.returncode == 0, result.stderr


def alert_with(path: str, value: object, number: int = 0, rule: str = "5760") -> dict:
    alert = json.loads(json.dumps(next(a for a in RAW_ALERTS if a["rule"]["id"] == rule)))
    alert["id"] = f"1800000000.{number}"
    alert["agent"]["name"] = "odd-machine"
    *parents, last = path.split(".")
    inner = alert
    for name in parents:
        inner = inner.setdefault(name, {})
    inner[last] = value
    return alert


def query_for(field: str, value: str) -> RecordQuery:
    filters = [{"field": field, "operator": "equals", "value": value}]
    return RecordQuery.model_validate(
        {"access_labels": ["soc"], "source": "wazuh", "limit": 100, "filters": filters}
    )


def errors_of(wazuh: WazuhIndexer, index: str, *alerts: Mapping) -> list[str]:
    """Stores alerts the way Wazuh does. Returns the error of each, or an empty text."""
    lines = [json.dumps(line) for alert in alerts for line in ({"create": {}}, alert)]
    path = f"/{index}/_bulk?refresh=true"
    answer = wazuh.raw("admin", "POST", path, content="\n".join(lines) + "\n").json()
    return [json.dumps(item["create"].get("error", "")).strip('"') for item in answer["items"]]


ODD_ALERTS = [alert_with(*odd, number) for number, odd in enumerate(ODD_VALUES)]


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_the_indexer_refuses_each_of_them_without_the_rules(wazuh: WazuhIndexer) -> None:
    """The control for the test below: when this fails, Wazuh no longer needs our rules."""
    with wazuh.own_index() as index:
        errors = errors_of(wazuh, index, *ODD_ALERTS)

    for (path, value), error in zip(ODD_VALUES, errors, strict=True):
        is_long = len(value) > 1000 or isinstance(value, list)
        kind = "max_bytes_length_exceeded_exception" if is_long else "failed to parse"
        assert kind in error, path


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
@pytest.mark.anyio
async def test_each_of_them_is_stored_and_found_with_the_rules(wazuh: WazuhIndexer) -> None:
    query = query_for("machine", "odd-machine")
    with wazuh.own_index() as index:
        assert errors_of(wazuh, index, *ODD_ALERTS) == [""] * len(ODD_ALERTS)
        connection, _ = wazuh.connect("everything")
        async with connection:
            found = await AlertSearch(connection).search_records(query)
            count = await AlertSearch(connection).count_records(query)

    assert count == len(ODD_ALERTS)
    assert found.unreadable == 0
    ids = {item.record.ref.source_id for item in found.evidence}
    assert ids == {alert["id"] for alert in ODD_ALERTS}


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_values_up_to_the_limit_can_still_be_searched(wazuh: WazuhIndexer) -> None:
    longest = "y" * script.MAX_CHARACTERS
    cases = [(longest, 1), (longest + "y", 0)]
    cases += [(WIDE * script.MAX_CHARACTERS, 1), (KEY * (script.MAX_CHARACTERS // 2), 1)]
    with wazuh.own_index() as index:
        alerts = [alert_with("data.srcuser", text, n) for n, (text, _) in enumerate(cases)]
        assert errors_of(wazuh, index, *alerts) == [""] * len(cases)
        for text, wanted in cases:
            body = {"query": {"term": {"data.srcuser": text}}}
            assert wazuh.admin("POST", f"/{index}/_count", body).json()["count"] == wanted


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
@pytest.mark.anyio
async def test_a_value_over_the_limit_is_missed_by_a_search_for_it(wazuh: WazuhIndexer) -> None:
    """The one search of ours that this can make wrong. Linux allows no path over 4,096 bytes."""
    start, end = "/etc/systemd/system/", "/a.service"
    alerts = [
        alert_with("syscheck.path", start + "d" * (length - len(start + end)) + end, number, "554")
        for number, length in enumerate((4096, script.MAX_CHARACTERS + 1))
    ]
    with wazuh.own_index() as index:
        assert errors_of(wazuh, index, *alerts) == ["", ""]
        connection, _ = wazuh.connect("everything")
        async with connection:
            search = AlertSearch(connection)
            found = {
                activity: [
                    item.record.ref.source_id
                    for item in (
                        await search.search_records(query_for("activity", activity))
                    ).evidence
                ]
                for activity in ("service_added", "file_added")
            }

    assert found == {"service_added": [alerts[0]["id"]], "file_added": [alerts[1]["id"]]}


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_a_new_field_accepts_another_type_later(wazuh: WazuhIndexer) -> None:
    with wazuh.own_index() as index:
        for first, later in ((7, "text"), (7.5, "text")):
            field = f"data.new_{type(first).__name__}"
            for number, value in enumerate((first, later)):
                assert errors_of(wazuh, index, alert_with(field, value, number)) == [""], field


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_a_field_that_can_be_a_group_in_other_logs_stays_open(wazuh: WazuhIndexer) -> None:
    names = ("package", "version", "home", "shell")
    alerts = [alert_with(f"data.{name}", {"name": "x"}, n) for n, name in enumerate(names)]
    with wazuh.own_index() as index:
        assert errors_of(wazuh, index, *alerts) == [""] * len(names)


def fields_of(alert: Mapping, start: str = "") -> set[str]:
    paths = set()
    for name, value in alert.items():
        path = f"{start}{name}"
        paths |= fields_of(value, f"{path}.") if isinstance(value, Mapping) else {path}
    return paths


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_every_field_of_the_sample_alerts_has_its_type_before_the_first_alert(
    wazuh: WazuhIndexer,
) -> None:
    index = f"{INDEX_START}empty"
    wazuh.admin("PUT", f"/{index}")
    with wazuh.own_index(name=index):
        fields = wazuh.admin("GET", f"/{index}/_mapping/field/*").json()[index]["mappings"]

    # Other programs can hold a group in these, so the script leaves their type open.
    left_open = {"data.package", "data.version", "data.home", "data.shell"}
    needed = set().union(*(fields_of(alert) for alert in STORED)) - left_open
    assert "agent.labels.team" in needed
    assert needed - set(fields) == set()


GROUP_AS_LABEL = {"agent": {"name": "odd-machine", "labels": {"team.part": "x"}}}


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_the_first_alert_of_a_day_does_not_decide_the_type_of_the_label(
    wazuh: WazuhIndexer,
) -> None:
    normal = alert_with("agent.labels", {"team": "team_a"}, 1)
    with wazuh.own_index() as index:
        odd, usual = errors_of(wazuh, index, alert_with("data.a", "a") | GROUP_AS_LABEL, normal)

    assert "mapper_parsing_exception" in odd
    assert usual == ""


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
@pytest.mark.parametrize("labels", [{"team.part": "x"}, {"team": 7}])
def test_stops_when_the_newest_index_has_the_wrong_type_for_the_label(
    wazuh: WazuhIndexer, labels: dict[str, object]
) -> None:
    first = alert_with("agent.labels", labels)
    today = INDEX_START + datetime.now(UTC).strftime("%Y.%m.%d")
    with wazuh.own_index(first, name=today) as index:
        result = keep_odd_alerts(wazuh)
        # The other rules are there all the same.
        errors = errors_of(wazuh, index, *ODD_ALERTS)

    assert result.returncode == 1
    assert "the type of agent.labels.team is wrong" in result.stderr
    assert "rules for new indexes are in place already" in result.stderr
    assert errors == [""] * len(ODD_ALERTS)


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_what_is_still_refused(wazuh: WazuhIndexer) -> None:
    """An alert without a readable time would be stored and then missing from most searches."""
    refused = [
        alert_with("timestamp", "yesterday"),
        alert_with("data.srcuser", {"name": "root"}),
        alert_with("syscheck", "text"),
        alert_with("rule.mail", "maybe"),
    ]
    with wazuh.own_index() as index:
        errors = errors_of(wazuh, index, *refused)

    for alert, error in zip(refused, errors, strict=True):
        assert json.loads(error)["type"] == "mapper_parsing_exception", alert


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_an_alert_over_the_field_limit_is_still_refused(wazuh: WazuhIndexer) -> None:
    many = alert_with("data.many", {f"name{number}": "x" for number in range(10_001)})
    with wazuh.own_index() as index:
        (error,) = errors_of(wazuh, index, many)

    assert "Limit of total fields [10000] has been exceeded" in error


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_an_alert_with_more_than_20_levels_is_still_refused(wazuh: WazuhIndexer) -> None:
    value: object = "x"
    for _ in range(20):
        value = {"a": value}
    with wazuh.own_index() as index:
        (error,) = errors_of(wazuh, index, alert_with("data.deep", value))

    assert "allowed limit of [20]" in error


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_the_newest_index_gets_the_rules_too_and_a_second_run_changes_nothing(
    wazuh: WazuhIndexer,
) -> None:
    now = datetime.now(UTC)
    today, yesterday = (
        INDEX_START + day.strftime("%Y.%m.%d") for day in (now, now - timedelta(days=1))
    )
    seen = alert_with("data.first_seen", "a"), alert_with("data.first_number", 7.5)
    samples = INDEX_START + "sample-security"
    of_wazuh = wazuh.admin("GET", "/_template/wazuh").json()
    with (
        wazuh.own_index(seen[0], name=yesterday),
        wazuh.own_index(seen[0], name=samples),
        wazuh.own_index(*seen, name=today) as index,
    ):
        first, second = keep_odd_alerts(wazuh), keep_odd_alerts(wazuh)
        later = [
            *ODD_ALERTS,
            alert_with("data.first_seen", TOO_LONG),
            alert_with("data.first_number", "text"),
        ]
        errors = errors_of(wazuh, index, *later)

    assert (first.returncode, second.returncode) == (0, 0), first.stderr + second.stderr
    assert first.stdout.count("updated") == 3
    assert f"Newest index, {today}" in first.stdout
    assert f"Skipped, not a daily index of Wazuh: '{samples}'" in first.stdout
    assert second.stdout.count("nothing to change") == 3
    assert errors == [""] * len(later)
    assert wazuh.admin("GET", "/_template/wazuh").json() == of_wazuh


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_rules_of_other_people_stay(wazuh: WazuhIndexer) -> None:
    today = INDEX_START + datetime.now(UTC).strftime("%Y.%m.%d")
    theirs = {"notes": {"match": "note_*", "mapping": {"type": "text"}}}
    with wazuh.own_index(alert_with("data.a", "a"), name=today) as index:
        present = wazuh.admin("GET", f"/{index}/_mapping").json()[index]["mappings"]
        rules = [theirs, *present["dynamic_templates"]]
        wazuh.admin("PUT", f"/{index}/_mapping", {"dynamic_templates": rules})
        runs = keep_odd_alerts(wazuh), keep_odd_alerts(wazuh)
        after = wazuh.admin("GET", f"/{index}/_mapping").json()[index]["mappings"]

    assert after["dynamic_templates"] == [theirs, *script.RULES_FOR_NEW_FIELDS]
    assert "nothing to change" in runs[1].stdout.splitlines()[-1]


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("with_rules")
def test_an_outdated_template_of_ours_is_replaced(wazuh: WazuhIndexer) -> None:
    """After an update of Wazuh ours can name a type that no longer fits, which stops new indexes.

    So the guide says to remove ours before an update. This is what happens otherwise.
    """
    before = wazuh.admin("GET", "/_template/wazuh").json()["wazuh"]
    changed = json.loads(json.dumps(before))
    changed["mappings"]["properties"]["location"] = {"type": "text", "analyzer": "standard"}
    index = f"/{INDEX_START}after-update"
    try:
        wazuh.admin("PUT", "/_template/wazuh", changed)
        assert wazuh.raw("admin", "PUT", index).status_code == 400
        result = keep_odd_alerts(wazuh)
        with wazuh.own_index() as own:
            errors = errors_of(wazuh, own, *ODD_ALERTS)
    finally:
        wazuh.admin("PUT", "/_template/wazuh", before)
        wazuh.raw("admin", "DELETE", index)

    assert result.returncode == 0, result.stderr
    assert "Rules for new indexes: updated." in result.stdout
    assert errors == [""] * len(ODD_ALERTS)


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
@pytest.mark.parametrize("kind", ["_template", "_index_template"])
def test_stops_before_any_change_when_somebody_else_has_a_template(
    wazuh: WazuhIndexer, kind: str
) -> None:
    path = f"/{kind}/team-extra"
    try:
        wazuh.admin("PUT", path, {"index_patterns": ["wazuh-alerts-*"]})
        result = keep_odd_alerts(wazuh)
        ours = wazuh.raw("admin", "GET", OURS).status_code
        pipeline = stored_pipeline(wazuh)
    finally:
        wazuh.admin("DELETE", path)

    assert result.returncode == 1
    assert "'team-extra'" in result.stderr
    assert "Nothing was changed" in result.stderr
    assert ours == 404
    assert pipeline == PIPELINE_OF_WAZUH


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_says_when_there_is_no_alert_index_yet(wazuh: WazuhIndexer) -> None:
    assert "No alert index yet. New ones get the rules." in keep_odd_alerts(wazuh).stdout


def stored_pipeline(wazuh: WazuhIndexer, path: str = PIPELINE) -> dict:
    return wazuh.admin("GET", path).json()[path.rpartition("/")[2]]


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_an_alert_that_the_pipeline_cannot_read_is_an_error_and_not_dropped(
    wazuh: WazuhIndexer,
) -> None:
    """The manager writes a line in its log for each error that it gets back."""
    name = PIPELINE.rpartition("/")[2]
    alerts = {"message": "no alert"}, {"message": json.dumps(alert_with("data.a", "a"))}
    with wazuh.own_index() as index:
        target = f"{index}/_bulk?pipeline={name}&refresh=true"
        lines = "".join(json.dumps(x) + "\n" for a in alerts for x in ({"create": {}}, a))
        before = wazuh.raw("admin", "POST", f"/{target}", content=lines).json()
        result = keep_odd_alerts(wazuh)
        after = wazuh.raw("admin", "POST", f"/{target}", content=lines).json()

    assert result.returncode == 0, result.stderr
    assert not before["errors"]
    refused, stored = (item["create"] for item in after["items"])
    # The manager sends an alert again after 429 or 5xx, and would then wait behind this one.
    assert refused["status"] == 400
    assert stored["status"] == 201


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_only_the_drop_leaves_the_pipeline(wazuh: WazuhIndexer) -> None:
    """After an update of Wazuh the pipeline of the earlier version is still there."""
    newer = "/_ingest/pipeline/filebeat-8.1.0-wazuh-alerts-pipeline"
    archives = "/_ingest/pipeline/filebeat-7.10.2-wazuh-archives-pipeline"
    try:
        for path in (newer, archives):
            wazuh.admin("PUT", path, PIPELINE_OF_WAZUH)
        first, second = keep_odd_alerts(wazuh), keep_odd_alerts(wazuh)
        after = [stored_pipeline(wazuh, path) for path in (PIPELINE, newer, archives)]
    finally:
        for path in (newer, archives):
            wazuh.raw("admin", "DELETE", path)

    kept = {name: PIPELINE_OF_WAZUH[name] for name in ("description", "processors")}
    assert after == [kept, kept, PIPELINE_OF_WAZUH]
    for path in (PIPELINE, newer):
        line = f"Pipeline {path.rpartition('/')[2]!r}: "
        assert f"{line}updated." in first.stdout
        assert f"{line}nothing to change." in second.stdout


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
@pytest.mark.parametrize(
    "theirs",
    [
        [{"set": {"field": "note", "value": "x"}}],
        [{"set": {"field": "note", "value": "x"}}, {"drop": {}}],
        [{"drop": {"if": "ctx.note != null"}}],
    ],
)
def test_the_error_steps_of_somebody_else_stay(wazuh: WazuhIndexer, theirs: list) -> None:
    changed = PIPELINE_OF_WAZUH | {"on_failure": theirs}
    wazuh.admin("PUT", PIPELINE, changed)

    result = keep_odd_alerts(wazuh)

    assert result.returncode == 0, result.stderr
    assert "left as it is" in result.stdout
    assert stored_pipeline(wazuh) == changed


@pytest.mark.wazuh_indexer
@pytest.mark.usefixtures("without_rules")
def test_stops_before_any_change_when_there_is_no_pipeline(wazuh: WazuhIndexer) -> None:
    wazuh.admin("DELETE", PIPELINE)
    result = keep_odd_alerts(wazuh)
    ours = wazuh.raw("admin", "GET", OURS).status_code
    wazuh.reset_pipeline()

    assert result.returncode == 1
    assert "pipeline of Wazuh is not there" in result.stderr
    assert "Start the manager" in result.stderr
    assert "Nothing was changed" in result.stderr
    assert ours == 404


@pytest.mark.wazuh_indexer
def test_stops_with_a_clear_message(wazuh: WazuhIndexer, tmp_path: Path) -> None:
    wrong = keep_odd_alerts(wazuh, password="wrong-password")  # noqa: S106 - invented
    other_name = keep_odd_alerts(wazuh, INDEXER_SERVER_NAME="other.host")
    no_address = keep_odd_alerts(wazuh, INDEXER_ADDRESS="127.0.0.1:port")
    no_file = keep_odd_alerts(wazuh, INDEXER_CERTIFICATE_AUTHORITY=str(tmp_path / "none"))
    # A key file would make the password readable for others, and a proxy would get the request.
    keys = tmp_path / "keys"
    fine = keep_odd_alerts(wazuh, SSLKEYLOGFILE=str(keys), HTTPS_PROXY="http://127.0.0.1:9")

    assert "refused the password of admin" in wrong.stderr
    assert "cannot be reached safely" in other_name.stderr
    assert "Check that Wazuh is running" in other_name.stderr
    assert "cannot read the certificate" in no_file.stderr
    assert "Set INDEXER_CERTIFICATE_AUTHORITY" in no_file.stderr
    assert "INDEXER_ADDRESS is not an address" in no_address.stderr
    runs = (wrong, other_name, no_address, no_file, fine)
    assert [run.returncode for run in runs] == [1, 1, 1, 1, 0]
    assert not keys.exists()
    password = wazuh.password("admin")
    for run in runs:
        assert password not in run.stdout + run.stderr
        assert "Traceback" not in run.stderr
