"""The rules for a real attack. Each one looks at one alert and what was found around it."""

from collections.abc import Mapping, Sequence
from types import MappingProxyType

from knowledge_platform.core import Record
from knowledge_platform.packs.wazuh import alert_text
from knowledge_platform.packs.wazuh.checks import (
    COMMAND,
    FAILURE_ACTIVITIES,
    FILE_ACTIVITIES,
    NEAR,
    NEW_ACCOUNT,
    SIGN_IN,
    SOFTWARE,
    UNKNOWN_NAME_RULES,
    person_of,
)
from knowledge_platform.packs.wazuh.scene import Finder, Met, Scene, between, count_attempts

# A program guesses fast and often. A person who mistypes gives up or asks for help before this.
MANY_FAILURES = 8
_LEAVES_A_TRACE = frozenset({COMMAND, NEW_ACCOUNT, SOFTWARE}) | FILE_ACTIVITIES


def sign_in_after_failures(scene: Scene, record: Record) -> Met | None:
    source = record.fields.get("source_ip")
    if source is None:
        return None
    if record.fields.get("activity") == SIGN_IN:
        return _guessed(scene, record)
    if record.fields.get("activity") not in FAILURE_ACTIVITIES:
        return None
    later = between(scene.sign_ins_from(source), record.occurred_at, record.occurred_at + NEAR)
    return next((met for item in later if (met := _guessed(scene, item))), None)


def _guessed(scene: Scene, sign_in: Record) -> Met | None:
    source, account = sign_in.fields.get("source_ip"), person_of(sign_in)
    if source is None or scene.planned(sign_in) or scene.is_usual_source(account, source):
        return None
    failures = between(
        scene.failures_from(source), sign_in.occurred_at - NEAR, sign_in.occurred_at
    )
    if (count := count_attempts(failures)) < MANY_FAILURES:
        return None
    return Met(
        f"{account!r} signed in from {source} after {count} failures, and {source} is not its"
        " usual source",
        (sign_in, *failures),
    )


def failures_on_real_account(scene: Scene, record: Record) -> Met | None:
    source = record.fields.get("source_ip")
    if source is None or record.fields.get("activity") not in FAILURE_ACTIVITIES:
        return None
    failures = [
        item
        for item in _failures_near(scene, record, source)
        if item.fields["rule_id"] not in UNKNOWN_NAME_RULES
        and not scene.is_usual_source(item.fields.get("account"), source)
    ]
    if (count := count_attempts(failures)) < MANY_FAILURES:
        return None
    return Met(f"{count} failures on accounts that exist, from the unusual {source}", (*failures,))


def many_unknown_names_inside(scene: Scene, record: Record) -> Met | None:
    source = record.fields.get("source_ip")
    if (
        source is None
        or record.fields.get("activity") not in FAILURE_ACTIVITIES
        or scene.is_outside(source)
    ):
        return None
    failures = [
        item
        for item in _failures_near(scene, record, source)
        if item.fields["rule_id"] in UNKNOWN_NAME_RULES
    ]
    if (count := count_attempts(failures)) < MANY_FAILURES:
        return None
    return Met(
        f"{count} failures on names that do not exist, from {source} in our network", (*failures,)
    )


def _failures_near(scene: Scene, record: Record, source: str) -> Sequence[Record]:
    moment = record.occurred_at
    return between(scene.failures_from(source), moment - NEAR, moment + NEAR)


def after_guessed_sign_in(scene: Scene, record: Record) -> Met | None:
    activity = record.fields.get("activity")
    if activity not in _LEAVES_A_TRACE:
        return None
    for sign_in in scene.sign_ins_before(record):
        # A command names its person, so another person's sign-in does not explain it.
        if activity == COMMAND and person_of(sign_in) != person_of(record):
            continue
        if met := _guessed(scene, sign_in):
            return Met(f"It happened just after this: {met.reason}", (record, *met.records))
    return None


def command_without_right(scene: Scene, record: Record) -> Met | None:
    person, machine = record.fields.get("acting_account"), record.fields["machine"]
    if (
        record.fields.get("activity") != COMMAND
        or person is None
        or scene.is_administrator(person, machine)
    ):
        return None
    return Met(f"{person!r} may not run commands as administrator on {machine}", (record,))


def hides_activity(_scene: Scene, record: Record) -> Met | None:
    if record.fields.get("activity") != COMMAND or not alert_text.hides_activity(
        record.fields.get("command", "")
    ):
        return None
    return Met("The command empties logs or stops the monitoring", (record,))


def new_administrator(scene: Scene, record: Record) -> Met | None:
    fields = record.fields
    diff = fields.get("file_diff", "")
    if fields.get("file_path") == "/etc/passwd" and alert_text.new_full_administrators(diff):
        return Met("The change gives an account user id 0", (record,))
    if fields.get("activity") != NEW_ACCOUNT:
        return None
    if alert_text.makes_full_administrator(fields.get("log", "")):
        return Met("The new account has user id or group id 0", (record,))
    near = between(scene.records, record.occurred_at - NEAR, record.occurred_at + NEAR)
    for item in near:
        if (
            item.fields.get("file_path") == "/etc/group"
            and item.fields["machine"] == fields["machine"]
            and fields.get("account") in _names_in(item)
        ):
            return Met("The new account is in an administrator group", (record, item))
    return None


def _names_in(group_change: Record) -> frozenset[str]:
    members = alert_text.new_group_members(group_change.fields.get("file_diff", ""))
    return frozenset(member.name for member in members)


def easier_access(scene: Scene, record: Record) -> Met | None:
    diff = record.fields.get("file_diff")
    path = record.fields.get("file_path", "")
    if diff is None or not alert_text.makes_access_easier(diff, path):
        return None
    usual = (
        item
        for item in scene.sign_ins_before(record)
        if scene.is_administrator(person_of(item), item.fields["machine"])
        and scene.is_usual_source(person_of(item), item.fields["source_ip"])
    )
    if next(usual, None) or scene.trusted_commands(record):
        return None
    return Met(
        "The change makes access easier, and no administrator was at work on the machine",
        (record,),
    )


HARMFUL: Mapping[str, tuple[str, Finder]] = MappingProxyType(
    {
        "sign_in_after_failures": (
            f"A sign-in after {MANY_FAILURES} or more failures, from an unusual source",
            sign_in_after_failures,
        ),
        "failures_on_real_account": (
            f"{MANY_FAILURES} or more failures on a real account from an unusual source",
            failures_on_real_account,
        ),
        "many_unknown_names_inside": (
            f"{MANY_FAILURES} or more failures on unknown names from inside our network",
            many_unknown_names_inside,
        ),
        "after_guessed_sign_in": (
            "A command, account, file or service after a sign-in that followed many failures",
            after_guessed_sign_in,
        ),
        "command_without_right": (
            "An administrator command by an account without that right",
            command_without_right,
        ),
        "hides_activity": (
            "A command that empties logs or stops the monitoring",
            hides_activity,
        ),
        "new_administrator": (
            "A new account with user id 0 or in an administrator group",
            new_administrator,
        ),
        "easier_access": (
            "A change that makes access easier, with no administrator at work",
            easier_access,
        ),
    }
)
