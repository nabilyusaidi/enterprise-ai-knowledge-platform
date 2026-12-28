"""Runs every lab situation and saves its alerts as cleaned samples.

Usage: uv run python deploy/wazuh/lab/save_samples.py

It replaces all files in samples/wazuh/alerts together, so they always come from one run.
Nothing is saved when an expected alert is missing or find_problems reports an alert.
"""

import ipaddress
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path

from run_situation import WAZUH_FOLDER, create_alerts, report_errors

SAMPLES_FOLDER = WAZUH_FOLDER.parents[1] / "samples" / "wazuh" / "alerts"

# Two situations in a row never use the same machine, so late alerts stay out of the next file.
# The sign-in attempts are apart because Wazuh repeats some of their alerts once a minute.
SITUATION_ORDER = (
    "new-user",
    "normal-activity",
    "changed-file",
    "failed-logins",
    "new-service",
    "failed-then-success",
)

# The outsider sits on the lab's private network, but must look like it comes from outside.
# 203.0.113.0/24 is reserved for documentation, so the new address belongs to nobody.
REPLACEMENTS = {"10.77.38.66": "203.0.113.66"}

IP_ADDRESS = re.compile(r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)")
KNOWN_NETWORKS = (
    ipaddress.ip_network("10.77.38.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
KNOWN_MACHINES = re.compile(r"web-01|db-01|wazuh\.manager")
KNOWN_ACCOUNTS = re.compile(r"admin|maria|root|temp-\d{4}-\d{6}")
# The shortest generated password is longer; shorter settings, such as names, are not secret.
MIN_SECRET_LENGTH = 12
# Wazuh copies the changed lines of files in /etc into its alerts.
SECRET_CONTENT = re.compile(r"\$(?:1|2[aby]|5|6|7|y|gy)\$|PRIVATE KEY-----")


def is_known_address(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(address in network for network in KNOWN_NETWORKS)


def read_secrets(wazuh_folder: Path) -> tuple[str, ...]:
    """Returns the values that must never appear in a sample."""
    settings = (wazuh_folder / ".env").read_text(encoding="utf-8").splitlines()
    values = [line.partition("=")[2].strip("\"' ") for line in settings]
    values.append((wazuh_folder / "local/authd.pass").read_text(encoding="utf-8").strip())
    return tuple(value for value in values if len(value) >= MIN_SECRET_LENGTH)


def text_at(alert: Mapping[str, object], section: str, name: str) -> str | None:
    """Returns a field such as data.srcip, or None when the alert does not have it."""
    fields = alert.get(section)
    value = fields.get(name) if isinstance(fields, Mapping) else None
    return None if value is None else str(value)


def find_problems(alert: Mapping[str, object], secrets: tuple[str, ...]) -> list[str]:
    """Names each place with a value the lab did not invent. Never shows a secret.

    Free text, such as the log line, is searched only for passwords, private keys and IPv4
    addresses.
    """
    text = json.dumps(alert, ensure_ascii=False)
    checks = (
        ("agent", "ip", is_known_address),
        ("data", "srcip", is_known_address),
        ("agent", "name", KNOWN_MACHINES.fullmatch),
        ("manager", "name", KNOWN_MACHINES.fullmatch),
        ("data", "srcuser", KNOWN_ACCOUNTS.fullmatch),
        ("data", "dstuser", KNOWN_ACCOUNTS.fullmatch),
    )
    fields = [
        f"unknown value in {section}.{name}: {value}"
        for section, name, is_known in checks
        if (value := text_at(alert, section, name)) is not None and not is_known(value)
    ]
    addresses = [
        f"unknown address {address}"
        for address in sorted(set(IP_ADDRESS.findall(text)))
        if not is_known_address(address)
    ]
    if any(secret in text for secret in secrets):
        return ["a lab password"]
    if SECRET_CONTENT.search(text):
        return ["a password hash or a private key"]
    return [*fields, *addresses]


def clean(alert: Mapping[str, object], secrets: tuple[str, ...]) -> dict[str, object]:
    """Returns a copy with the replacements made in every field, the log line included."""
    text = IP_ADDRESS.sub(
        lambda match: REPLACEMENTS.get(match[0], match[0]), json.dumps(alert, ensure_ascii=False)
    )
    cleaned = json.loads(text)
    if problems := find_problems(cleaned, secrets):
        raise ValueError(f"Nothing saved. Alert {alert.get('id')} has {'; '.join(problems)}")
    return cleaned


def write_samples(samples: Mapping[str, list[dict[str, object]]]) -> int:
    try:
        SAMPLES_FOLDER.mkdir(parents=True, exist_ok=True)
        for name, alerts in samples.items():
            text = json.dumps(alerts, indent=2, sort_keys=True, ensure_ascii=False)
            (SAMPLES_FOLDER / f"{name}.json").write_text(f"{text}\n", encoding="utf-8")
    except OSError as error:
        sys.stderr.write(
            f"Could not write the samples ({error}). The files may now come from two runs. "
            "Run the script again.\n"
        )
        return 1
    sys.stdout.write(f"Saved {len(samples)} files in {SAMPLES_FOLDER}\n")
    return 0


def save_all() -> int:
    secrets = read_secrets(WAZUH_FOLDER)
    samples = {}
    for name in SITUATION_ORDER:
        alerts, missing = create_alerts(name)
        if missing:
            sys.stderr.write("Nothing saved.\n")
            return 1
        samples[name] = [clean(alert.source, secrets) for alert in alerts]
    return write_samples(samples)


if __name__ == "__main__":
    sys.exit(report_errors(save_all))
