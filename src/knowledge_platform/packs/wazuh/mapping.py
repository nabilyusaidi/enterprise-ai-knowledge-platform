"""Turns alerts, runbooks and assets into records and documents.

The alert fields are explained in docs/architecture.md.
"""

import re
from collections.abc import Mapping
from datetime import datetime
from ipaddress import ip_address
from types import MappingProxyType

from knowledge_platform.core import (
    Document,
    FieldList,
    FieldSpec,
    FieldType,
    FieldValue,
    PackSource,
    RawItem,
    Record,
)

ACCESS_LABEL = "soc"
ALERT_KIND = "alert"
FILE_ADDED = "file_added"
SERVICE_ADDED = "service_added"

ACTIVITIES = MappingProxyType(
    {
        "5503": "login_failed",
        "5710": "login_failed",
        "5760": "login_failed",
        "5551": "repeated_login_failures",
        "5712": "repeated_login_failures",
        "5763": "repeated_login_failures",
        "5715": "login_succeeded",
        "40112": "login_succeeded",
        "5501": "session_opened",
        "5502": "session_closed",
        "5402": "administrator_command",
        "5403": "administrator_command",
        "5901": "group_created",
        "5902": "account_created",
        "550": "file_changed",
        "553": "file_deleted",
        "554": FILE_ADDED,
        # One name, because dpkg reports 2902 and 2904 for a removal too.
        "2901": "software_changed",
        "2902": "software_changed",
        "2903": "software_changed",
        "2904": "software_changed",
        "2932": "software_changed",
        "2933": "software_changed",
        "2934": "software_changed",
    }
)
# In these rules data.srcuser is the account that was tried. Elsewhere it is who acted.
UNKNOWN_ACCOUNT_RULES = frozenset({"5710", "5712"})
# Wazuh has no rule of its own for a new service: only a folder named systemd tells. The indexer
# gets this pattern too, so it uses only what both sides read the same way.
SERVICE_PATH = "(.*/)?systemd(/.*)?"
# NUL and halves of surrogate pairs, which the database refuses.
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


def _spec(
    name: str, description: str, *, field_type: FieldType = FieldType.TEXT, filterable: bool = True
) -> FieldSpec:
    return FieldSpec(name=name, type=field_type, description=description, filterable=filterable)


ALERT_FIELDS = FieldList(
    specs=(
        _spec("rule_id", "Wazuh rule that raised the alert"),
        _spec("rule_level", "Severity, 0 to 15", field_type=FieldType.INTEGER),
        _spec("rule_groups", "Groups of the rule", field_type=FieldType.TEXT_LIST),
        _spec("mitre_techniques", "MITRE ATT&CK technique ids", field_type=FieldType.TEXT_LIST),
        _spec("mitre_tactics", "MITRE ATT&CK attack stages", field_type=FieldType.TEXT_LIST),
        _spec("activity", "What happened: one value for all rules that mean the same"),
        _spec("machine", "Machine the alert is about"),
        _spec("source_ip", "Address the activity came from", field_type=FieldType.IP),
        _spec("account", "Account that was used, tried or created"),
        _spec("acting_account", "Account of the person who acted"),
        _spec("file_path", "File that was added, changed or deleted"),
        _spec("changed_attributes", "What changed about the file", field_type=FieldType.TEXT_LIST),
        _spec("file_diff", "Changed lines of the file", filterable=False),
        _spec("command", "Command that was run as administrator", filterable=False),
        _spec("log", "Original log line", filterable=False),
    )
)

ASSET_FIELDS = FieldList(
    specs=(
        _spec("name", "Name as it appears in the alerts"),
        _spec("address", "IP address of a machine", field_type=FieldType.IP),
        _spec("importance", "high, medium or low"),
        _spec("description", "What it is", filterable=False),
        _spec(
            "usual_sources",
            "Machines that an account signs in from",
            field_type=FieldType.TEXT_LIST,
            filterable=False,
        ),
        _spec(
            "machines",
            "Machines that an account uses, or * for all",
            field_type=FieldType.TEXT_LIST,
            filterable=False,
        ),
        _spec(
            "administrator_on",
            "Machines where an account is an administrator, or * for all",
            field_type=FieldType.TEXT_LIST,
            filterable=False,
        ),
        _spec("hours", "When an account is normally used", filterable=False),
    )
)


def _clean(value: object) -> object:
    """Return a copy of nested JSON without the characters that the database refuses."""
    if isinstance(value, str):
        return _UNSTORABLE.sub("", value)
    if isinstance(value, Mapping):
        return {key: _clean(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_clean(item) for item in value)
    return value


def _map_alert(raw: RawItem) -> Record:
    alert = _clean(raw.payload)
    rule = alert["rule"]
    data = alert.get("data", {})
    file = alert.get("syscheck", {})
    mitre = rule.get("mitre", {})
    account, acting_account = _accounts(rule["id"], data)
    return Record(
        ref=raw.ref,
        kind=ALERT_KIND,
        title=rule["description"],
        occurred_at=datetime.fromisoformat(alert["timestamp"]),
        access_label=ACCESS_LABEL,
        fields=_without_missing(
            {
                "rule_id": rule["id"],
                "rule_level": rule["level"],
                "rule_groups": rule["groups"],
                "mitre_techniques": mitre.get("id"),
                "mitre_tactics": mitre.get("tactic"),
                "activity": _activity(rule["id"], file.get("path")),
                "machine": alert["agent"]["name"],
                "source_ip": _address(data.get("srcip")),
                "account": account,
                "acting_account": acting_account,
                "file_path": file.get("path"),
                "changed_attributes": file.get("changed_attributes"),
                "file_diff": file.get("diff"),
                "command": data.get("command"),
                "log": alert.get("full_log"),
            }
        ),
    )


def _map_runbook(raw: RawItem) -> Document:
    runbook = _clean(raw.payload)
    text = runbook["text"]
    title = re.match(r"# (.+)", text)
    rules = re.search(r"^\*\*Rules:\*\* (.+)$", text, re.MULTILINE)
    if title is None or rules is None:
        raise ValueError("a runbook needs a title and a line with its rules")
    return Document(
        ref=raw.ref,
        kind="runbook",
        title=title[1],
        updated_at=datetime.fromisoformat(runbook["updated_at"]),
        access_label=ACCESS_LABEL,
        text=text,
        metadata={"rules": rules[1].split(", ")},
    )


def _map_asset(raw: RawItem) -> Record:
    row = _clean(raw.payload)
    return Record(
        ref=raw.ref,
        kind=row["type"],
        title=row["name"],
        occurred_at=None,
        access_label=ACCESS_LABEL,
        fields=_without_missing(
            {
                "name": row["name"],
                "address": _address(row["address"] or None),
                "importance": row["importance"],
                "description": row["description"],
                "usual_sources": _names(row.get("usual_sources")),
                "machines": _names(row.get("machines")),
                "administrator_on": _names(row.get("administrator_on")),
                "hours": row.get("hours") or None,
            }
        ),
    )


def _accounts(rule_id: str, data: Mapping[str, str]) -> tuple[str | None, str | None]:
    """Return the account the alert is about, and the account of the person who acted."""
    if rule_id in UNKNOWN_ACCOUNT_RULES:
        return data.get("srcuser"), None
    return data.get("dstuser"), data.get("srcuser")


def _activity(rule_id: str, file_path: str | None) -> str | None:
    activity = ACTIVITIES.get(rule_id)
    if activity == FILE_ADDED and file_path and re.fullmatch(SERVICE_PATH, file_path, re.DOTALL):
        return SERVICE_ADDED
    return activity


def _address(value: str | None) -> str | None:
    return None if value is None else str(ip_address(value))


def _names(value: str | None) -> tuple[str, ...] | None:
    return tuple((value or "").split()) or None


def _without_missing(fields: Mapping[str, FieldValue | None]) -> dict[str, FieldValue]:
    return {name: value for name, value in fields.items() if value is not None}


ALERTS = PackSource(source="wazuh", item_type=Record, mapping=_map_alert, field_list=ALERT_FIELDS)
RUNBOOKS = PackSource(source="runbooks", item_type=Document, mapping=_map_runbook)
ASSETS = PackSource(source="assets", item_type=Record, mapping=_map_asset, field_list=ASSET_FIELDS)
