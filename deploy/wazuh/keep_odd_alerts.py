"""Makes the Wazuh indexer store alerts that have a very long value or one of the wrong type.

Usage: uv run python deploy/wazuh/keep_odd_alerts.py
Guide: docs/setup/keep-odd-alerts.md

Without this the indexer refuses the whole alert. With it, only the odd value cannot be searched,
and the alert still shows it. The rules are made from Wazuh's own index template, which stays as
it is. They go into a second template for new indexes, and into the newest index.

Wazuh's pipeline drops an alert that it cannot process, and nobody is told. This takes the drop
out, so the manager writes a line in its log. The alert is still refused.
"""

import functools
import os
import re
import ssl
import sys
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from getpass import getpass
from http import HTTPStatus
from pathlib import Path
from urllib.parse import quote

import httpx2

# These settings are for the lab. Set them in the environment for another indexer.
ADDRESS = os.environ.get("INDEXER_ADDRESS", "127.0.0.1:9200")
# The certificate names this host, so the name is checked although the address is another one.
SERVER_NAME = os.environ.get("INDEXER_SERVER_NAME", "wazuh.indexer")
CERTIFICATE_AUTHORITY = Path(
    os.environ.get(
        "INDEXER_CERTIFICATE_AUTHORITY",
        Path(__file__).resolve().parent / "local" / "certs" / "root-ca.pem",
    )
)
ADMIN_NAME = os.environ.get("INDEXER_ADMIN_NAME", "admin")
TIMEOUT_SECONDS = 30

WAZUH_TEMPLATE = "/_template/wazuh"
OUR_TEMPLATE = "/_template/wazuh-odd-alerts"
# The name holds the version of Filebeat, the program in the manager that sends the alerts.
WAZUH_PIPELINES = "/_ingest/pipeline/filebeat-*-wazuh-alerts-pipeline"
SILENT_DROP = [{"drop": {}}]
# Above the order of Wazuh's template, so that these rules are added last.
ORDER = 10
# The limit of the indexer is 32,766 bytes. It counts a character of 4 bytes, such as an emoji, as
# two, so no more than 3 bytes belong to one that is counted.
MAX_CHARACTERS = 10_922
TYPES_THAT_CAN_BE_WRONG = frozenset(
    {"long", "integer", "double", "float", "date", "ip", "geo_point"}
)
# Wazuh makes one for each day. Other names, such as those of sample data, get no new alerts.
DAILY_INDEX = re.compile(r"wazuh-alerts-4\.x-\d{4}\.\d{2}\.\d{2}", re.ASCII)
# A search orders alerts by time. One without a readable time must stay refused, because it would
# be stored but missing from every search for a period.
STRICT_FIELDS = frozenset({"timestamp", "@timestamp"})
TEAM_LABEL = "agent.labels.team"
TEXT_TYPES = frozenset({"keyword", "text"})
# Fields of ordinary alerts that Wazuh's template does not name. Without a fixed type, the first
# alert of a day decides the type of a new field, and alerts with another type are then refused.
# Only fields that never hold a group. Wazuh also uses data.package, data.version, data.home and
# data.shell, but the logs of other programs can hold a group there. Those alerts would be refused
# every day, and without a fixed type that needs an unusual first alert.
FIXED_FIELDS = (
    TEAM_LABEL,
    "syscheck.changed_attributes",
    "data.arch",
    "data.dpkg_status",
    "data.euid",
    "data.gid",
    "data.pwd",
    "data.tty",
)
# For other fields that it does not name. Wazuh has the first rule too, without a limit.
RULES_FOR_NEW_FIELDS = [
    {
        "string_as_keyword": {
            "match_mapping_type": "string",
            "mapping": {"type": "keyword", "ignore_above": MAX_CHARACTERS},
        }
    },
    *(
        {
            f"{kind}_or_ignored": {
                "match_mapping_type": kind,
                "mapping": {"type": kind, "ignore_malformed": True},
            }
        }
        for kind in ("long", "double")
    ),
]

type Json = dict[str, object]


class StopError(Exception):
    """A reason to stop, in words for the person who runs this."""


def tolerant_fields(fields: Mapping[str, Json], *, top: bool = True) -> Json:
    """The same fields with the extra rules. Leaves out fields that need none."""
    result: Json = {}
    for name, field in fields.items():
        if top and name in STRICT_FIELDS:
            continue
        if "properties" in field:
            inner = tolerant_fields(field["properties"], top=False)
            if inner:
                result[name] = {**field, "properties": inner}
        elif field.get("type") == "keyword":
            limit = min(field.get("ignore_above", MAX_CHARACTERS), MAX_CHARACTERS)
            result[name] = {**field, "ignore_above": limit}
        elif field.get("type") in TYPES_THAT_CAN_BE_WRONG:
            result[name] = {**field, "ignore_malformed": True}
    return result


def is_group(field: Json) -> bool:
    return "properties" in field or field.get("type") in {"object", "nested"}


def with_fixed_field(fields: Mapping[str, Json], path: str) -> Json:
    """The same fields, and this one as a single text unless something is there already."""
    name, _, rest = path.partition(".")
    present = fields.get(name)
    if not rest:
        return {**fields, name: present or {"type": "keyword"}}
    if present is not None and not is_group(present):
        return dict(fields)
    inner = with_fixed_field((present or {}).get("properties", {}), rest)
    return {**fields, name: {**(present or {}), "properties": inner}}


def with_fixed_fields(fields: Mapping[str, Json]) -> Json:
    return functools.reduce(with_fixed_field, FIXED_FIELDS, dict(fields))


def wrong_fixed_fields(fields: Mapping[str, Json]) -> list[str]:
    """The fixed fields that hold a group, or are inside something that is not one.

    The label decides who sees an alert, so for that one only a text is right.
    """

    def is_wrong(path: str) -> bool:
        *parents, last = path.split(".")
        inner = fields
        for name in parents:
            if not is_group(inner[name]):
                return True
            inner = inner[name]["properties"]
        field = inner[last]
        return is_group(field) or (path == TEAM_LABEL and field["type"] not in TEXT_TYPES)

    return [path for path in FIXED_FIELDS if is_wrong(path)]


def merged(original: Json, changes: Json) -> Json:
    """The original with the changes, also inside groups. Nothing else gets lost."""
    return original | {
        name: merged(original[name], value)
        if isinstance(value, dict) and isinstance(original.get(name), dict)
        else value
        for name, value in changes.items()
    }


def rules_for_new_fields(present: Iterable[Json]) -> list[Json]:
    """The rules that are there, with our limits, then ours that are missing.

    The indexer replaces the whole list, and uses the first rule that fits a new field.
    """
    kept = [
        {name: merged(rule, tolerant_fields({"mapping": rule.get("mapping", {})}, top=False))}
        for item in present
        for name, rule in item.items()
    ]
    names = {name for rule in kept for name in rule}
    return kept + [rule for rule in RULES_FOR_NEW_FIELDS if not names & set(rule)]


def tolerant_mapping(mapping: Mapping[str, object]) -> Json:
    return {
        "dynamic_templates": rules_for_new_fields(mapping.get("dynamic_templates", [])),
        "properties": tolerant_fields(with_fixed_fields(mapping.get("properties", {}))),
    }


def holds(present: object, wanted: object) -> bool:
    """Whether everything wanted is there already. More may be there."""
    if isinstance(wanted, dict):
        return isinstance(present, dict) and all(
            name in present and holds(present[name], value) for name, value in wanted.items()
        )
    return present == wanted


def connect(password: str) -> httpx2.Client:
    # Not the default context: that one saves the keys of the connection when SSLKEYLOGFILE is
    # set, and asks for an extension that the authority of Wazuh does not have.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.hostname_checks_common_name = False
    try:
        context.load_verify_locations(cafile=CERTIFICATE_AUTHORITY)
    except OSError as error:
        reason = (
            f"cannot read the certificate in {CERTIFICATE_AUTHORITY}. "
            "Set INDEXER_CERTIFICATE_AUTHORITY to the file root-ca.pem of your Wazuh."
        )
        raise StopError(reason) from error
    try:
        return httpx2.Client(
            base_url=f"https://{ADDRESS}",
            auth=httpx2.BasicAuth(ADMIN_NAME, password),
            verify=context,
            timeout=TIMEOUT_SECONDS,
            # A proxy or a login named in the environment must not be used.
            trust_env=False,
        )
    except httpx2.InvalidURL as error:
        reason = "INDEXER_ADDRESS is not an address. It looks like 127.0.0.1:9200."
        raise StopError(reason) from error


def call(client: httpx2.Client, method: str, path: str, body: Json | None = None) -> Json:
    try:
        response = client.request(
            method, path, json=body, extensions={"sni_hostname": SERVER_NAME}
        )
    except httpx2.RequestError as error:
        reason = (
            f"the indexer at {ADDRESS} cannot be reached safely: {type(error).__name__}. "
            "Check that Wazuh is running, and that the address and the certificate belong to it."
        )
        raise StopError(reason) from error
    if response.status_code == HTTPStatus.UNAUTHORIZED:
        raise StopError(f"the indexer refused the password of {ADMIN_NAME}. Run this again.")
    if response.status_code == HTTPStatus.NOT_FOUND and method == "GET":
        return {}
    if not response.is_success:
        raise StopError(
            f"the indexer refused {method} {path}: status {response.status_code}, "
            f"{error_type(response)}. Its log says more. Then run this again."
        )
    try:
        return response.json()
    except ValueError as error:
        reason = f"the answer from {ADDRESS} is not from an indexer. Check INDEXER_ADDRESS."
        raise StopError(reason) from error


def error_type(response: httpx2.Response) -> str:
    """Only the kind of error, because its text can repeat a value of an alert."""
    try:
        kind = response.json()["error"]["type"]
    except ValueError, KeyError, TypeError:
        kind = None
    return kind if isinstance(kind, str) and re.fullmatch(r"[a-z_]+", kind) else "no known error"


def stop_at_other_templates(client: httpx2.Client) -> None:
    """Stops when somebody else has a template for the alert indexes too."""
    example = datetime.now(UTC).strftime("wazuh-alerts-4.x-%Y.%m.%d")
    old_kind = call(client, "GET", "/_template")
    new_kind = call(client, "GET", "/_index_template").get("index_templates", [])
    patterns = {name: item["index_patterns"] for name, item in old_kind.items()} | {
        item["name"]: item["index_template"]["index_patterns"] for item in new_kind
    }
    known = {path.rpartition("/")[2] for path in (WAZUH_TEMPLATE, OUR_TEMPLATE)}
    others = sorted(
        name
        for name, wanted in patterns.items()
        if (name not in known or name in {item["name"] for item in new_kind})
        and any(fnmatchcase(example, pattern) for pattern in wanted)
    )
    if others:
        raise StopError(
            f"another index template also counts for the alerts: {', '.join(map(repr, others))}. "
            "Together with ours it could give a field a type that does not work, and new indexes "
            "would fail. Nothing was changed. Ask its owner whether it can go."
        )


def update_template(client: httpx2.Client) -> bool:
    """Returns whether anything had to change."""
    theirs = call(client, "GET", WAZUH_TEMPLATE).get("wazuh")
    if theirs is None:
        raise StopError("the template of Wazuh is not there. Start the manager of Wazuh first.")
    wanted = {
        "order": ORDER,
        "index_patterns": theirs["index_patterns"],
        "mappings": tolerant_mapping(theirs["mappings"]),
    }
    ours = call(client, "GET", OUR_TEMPLATE).get(OUR_TEMPLATE.rpartition("/")[2], {})
    if all(ours.get(name) == value for name, value in wanted.items()):
        return False
    call(client, "PUT", OUR_TEMPLATE, wanted)
    return True


def read_pipelines(client: httpx2.Client) -> Json:
    pipelines = call(client, "GET", WAZUH_PIPELINES)
    if not pipelines:
        raise StopError(
            "the pipeline of Wazuh is not there. Nothing was changed. Start the manager of "
            "Wazuh, wait until it runs, and run this again."
        )
    return pipelines


def report_refused_alerts(client: httpx2.Client, pipelines: Json) -> str:
    """Without the drop, the manager gets an error back and writes it in its log.

    Returns what was done, in words.
    """
    lines = []
    for name, pipeline in sorted(pipelines.items()):
        on_failure = pipeline.get("on_failure")
        if on_failure and on_failure != SILENT_DROP:
            result = "left as it is, because somebody changed what it does after an error"
        else:
            has_to_change = bool(on_failure)
            if has_to_change:
                rest = {key: value for key, value in pipeline.items() if key != "on_failure"}
                call(client, "PUT", f"/_ingest/pipeline/{quote(name, safe='')}", rest)
            result = done(has_to_change)
        lines.append(f"Pipeline {name!r}: {result}.\n")
    return "".join(lines)


def update_newest_index(client: httpx2.Client) -> str:
    """A template only counts for new indexes, so the one in use gets the rules here.

    Returns what was done, in words.
    """
    indexes = call(client, "GET", "/wazuh-alerts-4.x-*/_mapping")
    # The names end in the date, so the last one is the newest.
    newest = max(filter(DAILY_INDEX.fullmatch, indexes), default=None)
    others = sorted(name for name in indexes if not DAILY_INDEX.fullmatch(name))
    skipped = "".join(f"Skipped, not a daily index of Wazuh: {name!r}.\n" for name in others)
    if newest is None:
        return f"{skipped}No alert index yet. New ones get the rules.\n"
    present = indexes[newest]["mappings"]
    wanted = tolerant_mapping(present)
    has_to_change = not holds(present, wanted)
    if has_to_change:
        call(client, "PUT", f"/{newest}/_mapping", wanted)
    wrong = wrong_fixed_fields(with_fixed_fields(present.get("properties", {})))
    if wrong:
        raise StopError(
            f"in the newest index, {newest}, the type of {', '.join(wrong)} is wrong and "
            "cannot be changed. The index of the next day gets the right one. Until then, alerts "
            "with that field can be refused or missed. They are in alerts.json on the manager."
        )
    return f"{skipped}Newest index, {newest}: {done(has_to_change)}.\n"


def done(has_changed: bool) -> str:
    return "updated" if has_changed else "nothing to change"


def read_password() -> str:
    prompt = f"Password of {ADMIN_NAME}: "
    try:
        typed = getpass(prompt) if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        typed.encode()
    except EOFError, UnicodeError:
        typed = ""
    if not typed:
        raise StopError("no password that can be used was typed. Run this again.")
    return typed


def main() -> int:
    first_step_done = False
    try:
        with connect(read_password()) as client:
            stop_at_other_templates(client)
            pipelines = read_pipelines(client)
            sys.stdout.write(f"Rules for new indexes: {done(update_template(client))}.\n")
            first_step_done = True
            sys.stdout.write(report_refused_alerts(client, pipelines))
            sys.stdout.write(update_newest_index(client))
    except StopError as error:
        reason = str(error)
    except KeyError, TypeError, AttributeError, ValueError:
        reason = f"the answer from {ADDRESS} is not one of a Wazuh 4 indexer. Check the address."
    except KeyboardInterrupt:
        reason = "you ended it. Run this again."
    else:
        return 0
    rest = " The rules for new indexes are in place already." if first_step_done else ""
    sys.stderr.write(f"\nStopped: {reason}{rest}\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
