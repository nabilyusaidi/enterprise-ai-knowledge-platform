"""The patterns for noise, and what blocks them.

A pattern names the checks it needs. The engine suggests noise only when those ran in full.
"""

from collections.abc import Sequence
from datetime import timedelta

from knowledge_platform.core import Record
from knowledge_platform.packs.wazuh import alert_text
from knowledge_platform.packs.wazuh.checks import (
    AGENT_STOPPED_RULES,
    COMMAND,
    FAILURE_ACTIVITIES,
    FILE_ACTIVITIES,
    FIRST_SU_RULE,
    NEAR,
    NEW_ACCOUNT,
    NEW_SERVICE,
    ON_SOURCE,
    REAL_ACCOUNT_RULES,
    SERIOUS_LEVEL,
    SESSION_OPENED_RULE,
    SIGN_IN,
    SOFTWARE,
    TAKEOVER_SIGNS,
    UNKNOWN_NAME_RULES,
    is_near,
    person_of,
    source_machines,
)
from knowledge_platform.packs.wazuh.harmful import HARMFUL
from knowledge_platform.packs.wazuh.scene import (
    Finder,
    Met,
    Scene,
    TrustedCommand,
    between,
    count_attempts,
)
from knowledge_platform.packs.wazuh.surroundings import PlannedKind, PlannedWork

# A person mistypes a few times. More than this needs a question to the person.
FEW_FAILURES = 3
_SAME_MINUTE = timedelta(seconds=60)
# What a change of the text alone touches. Anything else, such as the owner, is a second change.
_TEXT_ATTRIBUTES = frozenset({"size", "inode", "mtime", "md5", "sha1", "sha256"})
_ORDINARY_SIGN_IN = "5715"
# A new account changes these. The copies and locks hold nothing that the files do not show.
_ACCOUNT_LISTS = frozenset({"/etc/passwd", "/etc/group"})
_ACCOUNT_FILES = frozenset(
    f"/etc/{name}" for name in ("passwd", "group", "shadow", "gshadow", "subuid", "subgid")
)
_ACCOUNT_COPIES = frozenset(f"{path}{end}" for path in _ACCOUNT_FILES for end in ("-", ".lock"))


def planned_work(scene: Scene, record: Record) -> Met | None:
    work = scene.planned(record)
    if work is None or work.source is None:
        return None
    source = record.fields.get("source_ip")
    if source is None:
        return None
    if scene.failures_from(source) or scene.sign_ins_from(source):
        # The source did something besides its planned work.
        return None
    near = [
        item
        for item in scene.records
        if item.fields.get("source_ip") == source and is_near(item, record)
    ]
    if work.kind is PlannedKind.SIGN_IN_TEST and not _has_planned_numbers(work, near):
        return None
    return Met(f"Planned work: {work.name}", (*near,))


def _has_planned_numbers(work: PlannedWork, near: list[Record]) -> bool:
    failures = [item for item in near if item.fields["rule_id"] in REAL_ACCOUNT_RULES]
    others = [item for item in near if item.fields["rule_id"] in UNKNOWN_NAME_RULES]
    sign_ins = [item for item in near if item.fields.get("activity") == SIGN_IN]
    return (
        not others
        and len(failures) == work.failures
        and len(sign_ins) == 1
        and failures[-1].occurred_at <= sign_ins[0].occurred_at
    )


def outside_scan(scene: Scene, record: Record) -> Met | None:
    source = record.fields.get("source_ip")
    if (
        source is None
        or record.fields.get("activity") not in FAILURE_ACTIVITIES
        or not scene.is_outside(source)
    ):
        return None
    failures = scene.failures_from(source)
    if not failures or any(
        item.fields["rule_id"] not in UNKNOWN_NAME_RULES
        or scene.is_known_name(item.fields.get("account"))
        for item in failures
    ):
        return None
    return Met(f"{source} is outside and tried only names that do not exist", (*failures,))


def typing_mistake(scene: Scene, record: Record) -> Met | None:
    source, account = record.fields.get("source_ip"), person_of(record)
    if source is None or record.fields.get("activity") not in FAILURE_ACTIVITIES:
        return None
    failures = scene.failures_from(source)
    if (
        not failures
        or {person_of(item) for item in failures} != {account}
        or count_attempts(failures) > FEW_FAILURES
        or not all(scene.is_within_habits(account, item) for item in failures)
    ):
        return None
    return Met(
        f"At most {FEW_FAILURES} failures of {account!r} from the usual source", (*failures,)
    )


def ordinary_sign_in(scene: Scene, record: Record) -> Met | None:
    name = person_of(record)
    if record.fields["rule_id"] != _ORDINARY_SIGN_IN or not scene.is_within_habits(name, record):
        return None
    return Met(f"{name!r} signed in from the usual source, within the usual hours", (record,))


def read_only_command(scene: Scene, record: Record) -> Met | None:
    if record.fields.get("activity") != COMMAND or not alert_text.only_reads(
        record.fields.get("command", "")
    ):
        return None
    sign_in = scene.trusted_sign_in(record)
    if sign_in is None:
        return None
    return Met(
        f"The command only reads, and {person_of(record)!r} signed in from the usual source",
        (record, sign_in),
    )


def installed_software(scene: Scene, record: Record) -> Met | None:
    fields = record.fields
    for package, installed in _installed_near(scene, record).items():
        order = _order_of(scene, record, package)
        if order is None:
            continue
        if fields.get("activity") == NEW_SERVICE:
            fits = fields["file_path"] in alert_text.service_files(package)
        else:
            user = alert_text.new_user(fields.get("log", ""))
            fits = (
                fields.get("activity") == NEW_ACCOUNT
                and user is not None
                and user.is_system_account
                and user.name == package == fields.get("account")
            )
        if fits:
            return Met(
                f"It belongs to {package}, which {person_of(order.command)!r} installed then",
                (record, installed, *order),
            )
    return None


def _in_same_minute(scene: Scene, record: Record) -> Sequence[Record]:
    moment = record.occurred_at
    return between(scene.records, moment - _SAME_MINUTE, moment + _SAME_MINUTE)


def _installed_near(scene: Scene, record: Record) -> dict[str, Record]:
    found = {}
    for item in _in_same_minute(scene, record):
        if (
            item.fields.get("activity") == SOFTWARE
            and item.fields["machine"] == record.fields["machine"]
            and (package := alert_text.installed_package(item.fields.get("log", "")))
        ):
            found[package] = item
    return found


def _order_of(scene: Scene, record: Record, package: str) -> TrustedCommand | None:
    orders = (
        item
        for item in scene.trusted_commands(record)
        if package in alert_text.ordered_packages(item.command.fields.get("command", ""))
    )
    return next(orders, None)


def only_a_comment(scene: Scene, record: Record) -> Met | None:
    fields = record.fields
    path = fields.get("file_path")
    if (
        fields.get("activity") != "file_changed"
        # In other files a line with # can be active, for example in sudoers.
        or path != alert_text.SSH_SETTINGS
        or not _changes_text_alone(record)
        or not alert_text.changes_only_comments(fields.get("file_diff", ""))
    ):
        return None
    for order in scene.trusted_commands(record):
        if alert_text.edits_ssh_settings(order.command.fields.get("command", "")):
            return Met(
                f"Only a comment changed, and {person_of(order.command)!r} opened the file",
                (record, *order),
            )
    return None


def _changes_text_alone(change: Record) -> bool:
    attributes = frozenset(change.fields.get("changed_attributes", ()))
    return bool(attributes) and attributes <= _TEXT_ATTRIBUTES


def automatic_update(scene: Scene, record: Record) -> Met | None:
    work = scene.planned(record)
    if work is None or work.kind is not PlannedKind.SOFTWARE_UPDATE:
        return None
    machine = record.fields["machine"]
    someone = any(
        item.fields["machine"] == machine
        and is_near(item, record)
        and item.fields.get("activity") in {SIGN_IN, COMMAND}
        for item in scene.records
    )
    return None if someone else Met(f"Planned work: {work.name}", (record,))


# Every pattern of the checklist, in its order.
PATTERNS: tuple[Finder, ...] = (
    planned_work,
    outside_scan,
    typing_mistake,
    ordinary_sign_in,
    read_only_command,
    installed_software,
    only_a_comment,
    automatic_update,
)


def unexplained_activity(scene: Scene, record: Record) -> Met | None:
    """Work nearby that neither the fitting pattern nor a pattern of its own explains."""
    fitting = [met for pattern in PATTERNS if (met := pattern(scene, record))]
    if not fitting:
        return None
    explained = {record.ref} | {item.ref for met in fitting for item in met.records}
    for item in _nearby(scene, record):
        if item.ref in explained or scene.planned(item):
            continue
        if what := _unexplained(scene, item):
            return Met(f"Nearby, and not explained: {what}", (item,))
    return None


def _nearby(scene: Scene, record: Record) -> list[Record]:
    """On the same machine or by the same person, within the hour around."""
    moment, machine = record.occurred_at, record.fields["machine"]
    return [
        item
        for item in between(scene.records, moment - NEAR, moment + NEAR)
        if item.ref != record.ref
        and (item.fields["machine"] == machine or person_of(item) in scene.people)
    ]


def _unexplained(scene: Scene, item: Record) -> str | None:
    activity, fields = item.fields.get("activity"), item.fields
    if activity == COMMAND:
        command = fields.get("command", "")
        known = alert_text.only_reads(command) or alert_text.ordered_packages(command)
        return None if known and scene.trusted_sign_in(item) else "an administrator command"
    if activity == SOFTWARE:
        removed = alert_text.removes_package(fields.get("log", ""))
        return "removed software" if removed else None
    if activity in {NEW_ACCOUNT, NEW_SERVICE}:
        return None if installed_software(scene, item) else "a new account or service"
    if activity in FILE_ACTIVITIES:
        known = only_a_comment(scene, item) or _belongs_to_new_account(scene, item)
        return None if known else "a changed file"
    return None


def _belongs_to_new_account(scene: Scene, change: Record) -> bool:
    """A file with accounts that changed in the minute of an explained new account."""
    path, diff = change.fields.get("file_path"), change.fields.get("file_diff")
    is_copy = path in _ACCOUNT_COPIES
    if path not in _ACCOUNT_FILES and not is_copy:
        return False
    if change.fields.get("activity") == "file_changed":
        if not _changes_text_alone(change):
            return False
    elif not is_copy:
        return False
    accounts = frozenset(
        item.fields["account"]
        for item in _in_same_minute(scene, change)
        if item.fields.get("activity") == NEW_ACCOUNT
        and item.fields["machine"] == change.fields["machine"]
        and installed_software(scene, item)
    )
    if not accounts:
        return False
    if is_copy:
        return True
    if diff is None or alert_text.is_hidden_diff(diff):
        return path not in _ACCOUNT_LISTS
    return alert_text.only_adds_lines_of(diff, accounts)


def unknown_serious_alert(scene: Scene, record: Record) -> Met | None:
    if scene.unknown_serious <= 0:
        return None
    return Met(
        f"Nearby: {scene.unknown_serious} or more alerts of level {SERIOUS_LEVEL} or higher, of"
        " rules that this checklist does not know",
        (record,),
    )


def stopped_agent(scene: Scene, record: Record) -> Met | None:
    """What happened while the agent was silent raised no alert."""
    stops = [
        item for item in _nearby(scene, record) if item.fields["rule_id"] in AGENT_STOPPED_RULES
    ]
    if not stops:
        return None
    fields = stops[0].fields
    return Met(
        f"Nearby, the Wazuh agent stopped or lost its connection: alert {stops[0].ref.source_id}"
        f" of rule {fields['rule_id']} on {fields['machine']}",
        (*stops,),
    )


def sign_of_takeover(scene: Scene, record: Record) -> Met | None:
    for item in _nearby(scene, record):
        if what := _takeover_sign(item):
            fields = item.fields
            return Met(
                f"Nearby, {what}: alert {item.ref.source_id} of rule {fields['rule_id']}"
                f" on {fields['machine']}",
                (item,),
            )
    return None


def _takeover_sign(item: Record) -> str | None:
    rule = item.fields["rule_id"]
    if rule in {FIRST_SU_RULE, SESSION_OPENED_RULE}:
        is_root = alert_text.may_be_su_to_root(item.fields.get("log", ""))
        return (
            "someone became root with su, or a line about it cannot be read" if is_root else None
        )
    return TAKEOVER_SIGNS.get(rule)


def harmful_on_source(scene: Scene, record: Record) -> Met | None:
    """Something harmful on our machine that the activity came from, in the hours before."""
    machines = source_machines(scene.surroundings, record, scene.records)
    if not machines:
        return None
    moment = record.occurred_at
    for item in between(scene.records, moment - ON_SOURCE - NEAR, moment):
        # An older sign-in can have been guessed, and whoever did that is still there.
        is_recent = item.occurred_at >= moment - ON_SOURCE
        machine = item.fields["machine"]
        if machine not in machines or not (is_recent or item.fields.get("activity") == SIGN_IN):
            continue
        if met := _harm_of(scene, item):
            return Met(f"On the source machine {machine}: {met.reason}", met.records)
    return None


def _harm_of(scene: Scene, item: Record) -> Met | None:
    return next((met for _, find in HARMFUL.values() if (met := find(scene, item))), None)


def harmful_nearby(scene: Scene, record: Record) -> Met | None:
    """Something harmful on the same machine or by the same person, within the hour around."""
    for item in _nearby(scene, record):
        if item.fields.get("activity") == COMMAND and alert_text.opens_shell(
            item.fields.get("command", "")
        ):
            return Met("A full administrator shell was opened nearby", (item,))
        if met := _harm_of(scene, item):
            return Met(f"Nearby: {met.reason}", met.records)
    return None


def source_signed_in(scene: Scene, record: Record) -> Met | None:
    source = record.fields.get("source_ip")
    if (
        source is None
        or record.fields.get("activity") not in FAILURE_ACTIVITIES
        or scene.is_usual_source(person_of(record), source)
    ):
        return None
    found = scene.sign_ins_from(source)
    return Met(f"{source} tried passwords and also signed in", (*found,)) if found else None


def unusual_use_of_account(scene: Scene, _record: Record) -> Met | None:
    for person in sorted(scene.people):
        own = [
            item
            for item in scene.records
            if "source_ip" in item.fields and person_of(item) == person and not scene.planned(item)
        ]
        elsewhere = [
            item for item in own if not scene.is_usual_source(person, item.fields["source_ip"])
        ]
        if elsewhere:
            return Met(f"{person!r} was used or tried from an unusual source", (*elsewhere,))
        failures = [item for item in own if item.fields["rule_id"] in REAL_ACCOUNT_RULES]
        if len(failures) > FEW_FAILURES:
            return Met(f"More than {FEW_FAILURES} failures on {person!r}", (*failures,))
    return None
