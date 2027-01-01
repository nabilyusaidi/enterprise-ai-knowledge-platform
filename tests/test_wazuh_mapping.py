"""Checks that the record and document shapes fit the saved Wazuh samples."""

import asyncio
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fake_retriever import FakeRetriever
from wazuh_samples import (
    ALERT_RECORDS,
    ALERTS,
    ASSET_RECORDS,
    ASSETS,
    RAW_ALERTS,
    RUNBOOK_DOCUMENTS,
    RUNBOOKS,
    SAMPLES_FOLDER,
    map_alert,
    read_alerts,
    read_assets,
)

from knowledge_platform.core import (
    Filter,
    FilterOperator,
    MappingError,
    PackSource,
    RawItem,
    Record,
    RecordQuery,
    SourceRef,
)

ROOT = Path(__file__).parents[1]


def search(
    source: PackSource,
    records: list[Record],
    *,
    occurred_from: datetime | None = None,
    **equals: str,
) -> list[Record]:
    """Return the records whose fields have exactly these values, oldest first."""
    query = RecordQuery(
        access_labels=frozenset({"soc"}),
        source=source.source,
        occurred_from=occurred_from,
        filters=tuple(
            Filter(field=field, operator=FilterOperator.EQUALS, value=value)
            for field, value in equals.items()
        ),
        oldest_first=True,
        limit=100,
    )
    results = asyncio.run(FakeRetriever(source.field_list, records).search_records(query))
    assert not results.has_more
    return [item.record for item in results.evidence]


def value_at(item: dict, path: str) -> object:
    """Return the value at a dotted path such as `rule.id`, or None when it is missing."""
    name, _, rest = path.partition(".")
    value = item.get(name)
    if not rest:
        return value
    return value_at(value, rest) if isinstance(value, dict) else None


@pytest.fixture(scope="module")
def alerts() -> list[Record]:
    return ALERT_RECORDS


@pytest.fixture(scope="module")
def assets() -> list[Record]:
    return ASSET_RECORDS


def with_rule(alerts: list[Record], rule: str) -> list[Record]:
    return [alert for alert in alerts if alert.fields["rule_id"] == rule]


def test_every_alert_maps_and_keeps_its_time(alerts: list[Record]) -> None:
    assert len(alerts) == 110
    for record, raw in zip(alerts, RAW_ALERTS, strict=True):
        assert (record.ref.instance, record.ref.source_id) == ("lab", raw["id"])
        assert record.occurred_at == datetime.fromisoformat(raw["@timestamp"])
        assert record.title == raw["rule"]["description"]


def test_every_rule_in_the_samples_has_the_right_activity(alerts: list[Record]) -> None:
    activities: dict[str, set[object]] = {}
    for alert in alerts:
        activities.setdefault(alert.fields["rule_id"], set()).add(alert.fields.get("activity"))

    assert activities == {
        "550": {"file_changed"},
        "553": {"file_deleted"},
        "554": {"file_added", "service_added"},
        "5402": {"administrator_command"},
        "5501": {"session_opened"},
        "5502": {"session_closed"},
        "5503": {"login_failed"},
        "5551": {"repeated_login_failures"},
        "5710": {"login_failed"},
        "5712": {"repeated_login_failures"},
        "5715": {"login_succeeded"},
        "5760": {"login_failed"},
        "5763": {"repeated_login_failures"},
        "5901": {"group_created"},
        "5902": {"account_created"},
        "40112": {"login_succeeded"},
    }


COPIED_FIELDS = {
    "rule_id": "rule.id",
    "rule_level": "rule.level",
    "rule_groups": "rule.groups",
    "mitre_techniques": "rule.mitre.id",
    "mitre_tactics": "rule.mitre.tactic",
    "machine": "agent.name",
    "source_ip": "data.srcip",
    "file_path": "syscheck.path",
    "changed_attributes": "syscheck.changed_attributes",
    "file_diff": "syscheck.diff",
    "command": "data.command",
    "log": "full_log",
}
# Each of these has its own test, because the mapping does more than copy a value.
WORKED_OUT_FIELDS = {"activity", "account", "acting_account"}


@pytest.mark.parametrize(("field", "path"), COPIED_FIELDS.items())
def test_copied_fields_keep_their_value(alerts: list[Record], field: str, path: str) -> None:
    mapped = [alert.fields.get(field) for alert in alerts]
    original = [value_at(alert, path) for alert in RAW_ALERTS]

    assert [list(value) if isinstance(value, tuple) else value for value in mapped] == original


def test_every_declared_field_has_its_value_checked() -> None:
    declared = {spec.name for spec in ALERTS.field_list.specs}

    assert declared == COPIED_FIELDS.keys() | WORKED_OUT_FIELDS


def test_accounts_come_from_the_right_field_for_every_alert(alerts: list[Record]) -> None:
    for record, raw in zip(alerts, RAW_ALERTS, strict=True):
        tried = value_at(raw, "data.srcuser")
        used = value_at(raw, "data.dstuser")
        expected = (tried, None) if raw["rule"]["id"] in {"5710", "5712"} else (used, tried)

        assert (record.fields.get("account"), record.fields.get("acting_account")) == expected


def test_finds_the_sign_in_after_the_failures(alerts: list[Record]) -> None:
    first_failure = map_alert(read_alerts("failed-then-success")[0])

    found = search(
        ALERTS,
        alerts,
        source_ip=first_failure.fields["source_ip"],
        activity="login_succeeded",
        occurred_from=first_failure.occurred_at,
    )

    assert [(item.fields["rule_id"], item.fields["account"]) for item in found] == [
        ("40112", "maria")
    ]


def test_finds_a_new_service_among_the_new_files(alerts: list[Record]) -> None:
    found = search(ALERTS, alerts, machine="web-01", activity="service_added")

    assert len(found) == 1
    assert found[0].fields["file_path"].startswith("/etc/systemd/")
    other_files = search(ALERTS, alerts, activity="file_added")
    assert other_files
    assert not any(item.fields["file_path"].endswith(".service") for item in other_files)


def test_a_changed_service_file_is_not_a_new_service() -> None:
    raw = read_alerts("changed-file")[0]
    changed = raw | {"syscheck": raw["syscheck"] | {"path": "/etc/systemd/system/a.service"}}

    assert map_alert(changed).fields["activity"] == "file_changed"


def test_finds_attempts_on_an_account_that_does_not_exist(alerts: list[Record]) -> None:
    found = search(ALERTS, alerts, account="admin")

    assert {item.ref.source_id for item in found} == {
        alert["id"] for alert in RAW_ALERTS if value_at(alert, "data.srcuser") == "admin"
    }
    assert {item.fields["rule_id"] for item in found} == {"5710", "5712"}
    assert not any("acting_account" in item.fields for item in found)


def test_separates_who_acted_from_the_account_used(alerts: list[Record]) -> None:
    found = search(ALERTS, alerts, acting_account="maria", activity="administrator_command")

    assert [(item.fields["account"], item.fields["command"]) for item in found] == [
        ("root", "/usr/bin/ls /root"),
        ("root", "/usr/bin/cat /etc/hostname"),
    ]


@pytest.mark.parametrize("rule", ["5503", "5551"])
def test_rules_5503_and_5551_name_only_accounts_that_exist(
    alerts: list[Record], rule: str
) -> None:
    found = with_rule(alerts, rule)

    assert {item.fields.get("account") for item in found} == {"maria", None}


@pytest.mark.parametrize("rule", ["550", "553", "554"])
def test_file_alerts_name_no_person_or_address(alerts: list[Record], rule: str) -> None:
    for alert in with_rule(alerts, rule):
        assert not {"account", "acting_account", "source_ip"} & set(alert.fields)
        assert alert.fields["file_path"]


@pytest.mark.parametrize("rule", ["2901", "2902", "2903", "2904", "2932", "2933", "2934"])
def test_one_search_finds_every_software_alert(alerts: list[Record], rule: str) -> None:
    raw = read_alerts("changed-file")[0]
    line = "2026-12-31 13:44:12 status installed nginx:amd64 1.0"
    software = {name: value for name, value in raw.items() if name != "syscheck"} | {
        "id": "software",
        "rule": raw["rule"] | {"id": rule, "groups": ["syslog", "dpkg"]},
        "full_log": line,
    }

    found = search(ALERTS, [*alerts, map_alert(software)], activity="software_changed")

    assert [(item.fields["rule_id"], item.fields["log"]) for item in found] == [(rule, line)]


def test_an_alert_with_an_unknown_rule_has_no_activity() -> None:
    raw = read_alerts("changed-file")[0]

    record = map_alert(raw | {"rule": raw["rule"] | {"id": "1002"}})

    assert "activity" not in record.fields


def test_an_alert_without_a_time_is_refused() -> None:
    raw = {name: value for name, value in RAW_ALERTS[0].items() if name != "timestamp"}

    with pytest.raises(MappingError):
        map_alert(raw)


def test_every_runbook_maps() -> None:
    assert len(RUNBOOK_DOCUMENTS) == 8
    for runbook in RUNBOOK_DOCUMENTS:
        path = SAMPLES_FOLDER / "runbooks" / runbook.ref.source_id
        text = path.read_text(encoding="utf-8")

        assert text.startswith(f"# {runbook.title}\n")
        assert (runbook.kind, runbook.ref.instance) == ("runbook", "samples")
        assert runbook.text == text
        assert runbook.updated_at == datetime.fromtimestamp(path.stat().st_mtime, UTC)
        assert f"**Rules:** {', '.join(runbook.metadata['rules'])}\n" in text


def test_every_asset_maps_without_a_time(assets: list[Record]) -> None:
    for asset, row in zip(assets, read_assets(), strict=True):
        assert asset.occurred_at is None
        assert (asset.kind, asset.title) == (row["type"], row["name"])
        names = ("usual_sources", "machines", "administrator_on")
        texts = ("name", "address", "importance", "description", "hours")
        assert asset.fields == {
            **{name: row[name] for name in texts if row[name]},
            **{name: tuple(row[name].split()) for name in names if row[name]},
        }


def test_an_asset_keeps_its_facts_and_an_older_list_still_maps() -> None:
    old = {"type": "account", "name": "a", "address": "", "importance": "low", "description": "b"}
    facts = {"usual_sources": "x y", "machines": "*", "administrator_on": "", "hours": "1"}

    def fields(row: dict[str, str]) -> dict[str, object]:
        ref = SourceRef(source="assets", instance="samples", source_id="account:a")
        return dict(ASSETS.map(RawItem(ref=ref, payload=row)).fields)

    assert fields(old) == {"name": "a", "importance": "low", "description": "b"}
    assert fields(old | facts) == fields(old) | {
        "usual_sources": ("x", "y"),
        "machines": ("*",),
        "hours": "1",
    }


UNSTORABLE = "\x00\ud83d"


def test_an_alert_loses_the_characters_that_the_database_refuses() -> None:
    raw = read_alerts("changed-file")[0]
    changed = raw | {
        "full_log": f"a{UNSTORABLE}b \U0001f600",
        "rule": raw["rule"] | {"description": f"{UNSTORABLE}title", "groups": [f"x{UNSTORABLE}"]},
    }

    record = map_alert(changed)

    assert record.title == "title"
    assert record.fields["log"] == "ab \U0001f600"
    assert record.fields["rule_groups"] == ("x",)


@pytest.mark.parametrize(
    ("source", "payload"),
    [
        (
            RUNBOOKS,
            {
                "text": f"# Ti{UNSTORABLE}tle\n\n**Rules:** 5{UNSTORABLE}54\n",
                "updated_at": "2026-12-27T01:00:00+00:00",
            },
        ),
        (
            ASSETS,
            {
                "type": "machine",
                "name": f"Ti{UNSTORABLE}tle",
                "address": f"10.0.0.1{UNSTORABLE}",
                "importance": "high",
                "description": f"Server{UNSTORABLE}",
            },
        ),
    ],
    ids=["runbook", "asset"],
)
def test_runbooks_and_assets_lose_those_characters_too(
    source: PackSource, payload: dict[str, str]
) -> None:
    ref = SourceRef(source=source.source, instance="samples", source_id="a")

    item = source.map(RawItem(ref=ref, payload=payload))

    assert item.title == "Title"
    assert "\x00" not in repr(item)
    assert "\\x00" not in repr(item)
    assert "\\ud83d" not in repr(item)


def test_finds_how_important_the_target_is(alerts: list[Record], assets: list[Record]) -> None:
    target = with_rule(alerts, "40112")[0]

    machines = search(ASSETS, assets, name=target.fields["machine"])
    accounts = search(ASSETS, assets, name=target.fields["account"])

    assert [(item.kind, item.fields["importance"]) for item in machines] == [("machine", "high")]
    assert [(item.kind, item.fields["importance"]) for item in accounts] == [("account", "high")]


def test_an_asset_without_an_address_leaves_it_out(assets: list[Record]) -> None:
    manager = search(ASSETS, assets, name="wazuh.manager")[0]

    assert "address" not in manager.fields


def test_assets_never_look_like_something_recent(assets: list[Record]) -> None:
    long_ago = datetime(2025, 1, 1, tzinfo=UTC)

    assert search(ASSETS, assets, occurred_from=long_ago) == []


def architecture_table(header_start: str) -> list[list[str]]:
    """Return the rows of the table in architecture.md whose header starts this way."""
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    table = re.search(
        rf"^\| {re.escape(header_start)} \|.*\n\|[ -|]+\n((?:\|.*\n)+)", text, re.MULTILINE
    )
    assert table is not None, f"no table that starts with {header_start!r}"
    return [
        [cell.strip() for cell in line.strip("|").split("|")] for line in table[1].splitlines()
    ]


def names_in(cell: str) -> set[str]:
    return set(re.findall(r"`([^`]+)`", cell))


def test_the_documented_checklist_uses_declared_fields() -> None:
    rows = architecture_table("# | Check")
    used = {name for row in rows for name in names_in(row[3])}

    assert len(rows) == 8
    assert used - {"title", "occurred_at"} <= {spec.name for spec in ALERTS.field_list.specs}


def test_the_documented_fields_are_the_declared_ones() -> None:
    documented = {name for row in architecture_table("Our field") for name in names_in(row[0])}

    assert documented == {spec.name for spec in ALERTS.field_list.specs}


def test_the_documented_wazuh_fields_are_in_the_samples() -> None:
    documented = {name for row in architecture_table("Our field") for name in names_in(row[1])}

    assert documented
    assert {
        path for path in documented if all(value_at(alert, path) is None for alert in RAW_ALERTS)
    } == set()
