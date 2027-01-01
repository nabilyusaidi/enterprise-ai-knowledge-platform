"""Reads what only the text of an alert shows: commands, useradd and dpkg lines, changed lines.

Every pattern covers the whole text or a whole line, so that a name or a path that looks like
something else cannot fake it. What does not fit is unknown, and never harmless.
"""

import posixpath
import re
from pathlib import PurePosixPath
from typing import NamedTuple

SSH_SETTINGS = "/etc/ssh/sshd_config"
ROOT = "root"
ADMINISTRATOR_GROUPS = frozenset({"root", "sudo", "admin", "wheel", "adm", "docker"})
# Their members can make themselves administrator, through a container or the raw disk. They are
# apart because a new account in one of them is not by itself a new administrator.
_GROUPS_NEAR_ADMINISTRATOR = frozenset({"lxd", "disk"})

_UNIT = r"[A-Za-z0-9][A-Za-z0-9@_-]*(?:\.(?:service|timer|socket))?"
# No dot at the start of a part, so a path cannot go back up.
_PATH = r"(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+/?"
_ONLY_READS = re.compile(
    rf"/usr/bin/(?:"
    rf"systemctl (?:status|is-active|is-enabled) {_UNIT}|systemctl (?:status|list-units)"
    rf"|journalctl(?: -u {_UNIT})?"
    rf"|(?:cat|tail|head) /var/log{_PATH}"
    rf"|ls(?: -[alh]+)?(?: /| {_PATH})?"
    rf"|df(?: -h)?|docker ps(?: -a)?|id|ss -[tulnpa]+"
    rf")"
)
_PACKAGE = r"[a-z0-9][a-z0-9+.-]*"
_INSTALLS = re.compile(
    rf"(?:/usr/bin/)?apt(?:-get)?(?: -y| --yes)? install(?: -y| --yes)?((?: {_PACKAGE})+)"
)
# apt removes a package with the first after its name, also in `apt install`, and installs one with
# the second, also in `apt remove`.
_REMOVES_AFTER_NAME, _INSTALLS_AFTER_NAME = "-", "+"
_EDITS_SSH_SETTINGS = re.compile(
    rf"(?:/usr/bin/(?:nano|vi|vim)|(?:/usr/bin/)?sudoedit) {re.escape(SSH_SETTINGS)}"
)
_INSTALLED = re.compile(rf"\S+ \S+ status installed ({_PACKAGE})(?::[a-z0-9]+)? \S+")
_REMOVED = re.compile(
    rf"\S+ \S+ (?:remove|purge|status (?:config-files|not-installed)) {_PACKAGE}(?::[a-z0-9]+)? .+"
)
_UPGRADED = re.compile(rf"\S+ \S+ upgrade {_PACKAGE}(?::[a-z0-9]+)? \S+ \S+")
# An id has at most 10 digits. Python refuses to read a number with thousands of them.
_NEW_USER = re.compile(
    r"\bnew user: name=([A-Za-z0-9_.][A-Za-z0-9_.-]*\$?), UID=([0-9]{1,10}), GID=([0-9]{1,10}),"
    r" home=([^,]*), shell=([^,]*)(?:, from=[^,]*)?$"
)
_ZERO_ID = re.compile(r"\b[UG]ID=0+,")
_NO_SIGN_IN = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"})
_LAST_SYSTEM_ID = 999

_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "fish", "su"})
_LOGS = re.compile(r"/var/log(?![A-Za-z0-9_-])")
# The programs, keys and own logs of Wazuh.
_AGENT = re.compile(r"/var/ossec(?![A-Za-z0-9_.-])")
# These change or remove every file they name. The ones after them only write to some.
_EMPTIES = frozenset({"truncate", "rm", "shred", "unlink", "mv"})
_WRITES = frozenset({"tee", "cp", "dd", "sed"})
# These put an empty file in the place of a log.
_REPLACES = frozenset({"ln", "install", "rsync"})
_EMPTY_FILES = frozenset({"/dev/null", "/dev/zero"})
_REDIRECT = re.compile(r">\|?\s*([^\s;|&<>]+)")
# A number before `>` starts at its first digit, so a long one is read only once.
_REDIRECTED = re.compile(r"(?:(?<![0-9])[0-9]+)?>+[|&]?\s*[^\s;|&<>]*")
_EDITS_IN_PLACE = re.compile(r"-[A-Za-z]*i.*|--in-place.*")
# Only switches without a value may come before the `i`: in `-Mstrict` it is part of a name.
_PERL_EDITS_IN_PLACE = re.compile(r"-[0-9afglnpsStTuUwWX]*i.*")
_PERL_PROGRAM = re.compile(r"-[0-9afglnpsStTuUwWX]*[eE].*")
_QUOTED_PERL_PROGRAM = re.compile(
    r"""(\s-[0-9afglnpsStTuUwWX]*[eE])\s*(?:'[^']*'|"(?:[^"\\]|\\.)*+")""", re.DOTALL
)
_STOPS = frozenset({"stop", "disable", "mask", "kill", "pkill", "killall"})
_PACKAGE_TOOLS = frozenset({"apt", "apt-get", "aptitude", "dpkg"})
_REMOVES = frozenset({"remove", "purge", "-r", "-P", "--remove", "--purge"})
# These also work without a name, so only a name in the same command counts.
_REMOVES_UNUSED = frozenset({"autoremove", "auto-remove", "autopurge"})
# With one of these apt only shows what it would do. For dpkg `-s` shows the status of a package.
_SIMULATES = frozenset({"-s", "--simulate", "--just-print", "--dry-run", "--recon", "--no-act"})
_DPKG_SIMULATES = frozenset({"--simulate", "--dry-run", "--no-act"})
# Only next to these. Another option can switch it off, and `$(...)` or `#` has words of its own.
_PLAIN_OPTIONS = frozenset({"-y", "--yes", "--assume-yes", "-q", "-qq", "--purge"})
_PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:+=~-]*")
_MONITORING = re.compile(r"(?:wazuh|ossec|rsyslog|syslog|auditd|systemd-journald)\S*")

# `-D` deletes every audit rule, and `-e 0` switches the audit off.
_AUDIT_OFF = re.compile(r"(?:^| )(?:-D|-e ?0)(?= |$)")

_HIDDEN_DIFF = "Diff truncated due to 'nodiff' configuration detected for this file."
_DIFF_POSITION = re.compile(r"\d+(?:,\d+)?[acd]\d+(?:,\d+)?")
_MAKES_ACCESS_EASIER = (
    # The SSH server also reads `PermitRootLogin = "yes"`.
    re.compile(
        r"(?i:(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)"
        r"(?:\s*=\s*|\s+)[\"']?yes\b)"
    ),
    re.compile(r"(?i:AuthorizedKeysFile)(?:\s|=)"),
    # A right in a file that sudoers includes from anywhere.
    re.compile(r"[^#\s]\S*\s[^#(]*=\s*(?:\([^)]*\)\s*\S|NOPASSWD:)"),
    re.compile(r"[a-z-]+\s[^#]*\bpam_permit\.so\b"),
)
# Without this setting the SSH server accepts passwords.
_REFUSES_PASSWORDS = re.compile(r"(?i:PasswordAuthentication(?:\s*=\s*|\s+)[\"']?no\b)")
_SSH_SERVER_FILES = re.compile(rf"{re.escape(SSH_SETTINGS)}(?:\.d/.+)?")
# The SSH server reads both by default.
_ROOT_KEYS = frozenset({"/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"})
_KEY = re.compile(r"[^#]")
_SUDOERS = re.compile(r"/etc/sudoers(?:\.d/.+)?")
# Every line `who where = what` gives a right. A `#` before a number is a user id, not a comment.
_SUDO_RIGHT = re.compile(
    r"(?!Defaults(?:[@:!>\s]|$)|(?:User|Runas|Host|Cmnd|Cmd)_Alias\s)"
    r"(?:#[0-9]|[^#\s=])[^=]*=\s*\S"
)
_UNKNOWN_NAME_LINE = re.compile(
    r"\bsshd(?:-session)?\[([0-9]+)\]: (?:Invalid user|(Failed password for invalid user)) "
)
# How every line of the system log starts: the time in one of two forms, then the machine.
_LOG_START = r"(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+|[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}) \S+ "
_OPENED = "session opened for user "
# What follows `by` is free text, because a name can hold almost anything.
_OPENED_FOR = rf"{_OPENED}(?P<name>[^\s()]+)(?:\(uid=(?P<user_id>[0-9]{{1,10}})\))?(?: by .*)?"
_SESSION = re.compile(
    rf"{_LOG_START}\S+: pam_unix\((?P<service>[A-Za-z0-9_.-]+):session\): {_OPENED_FOR}"
)
# Older forms, which Wazuh still reads. In the last one the two names have `:` or `-` in between.
_OLD_SU = tuple(
    re.compile(rf"{_LOG_START}su(?:\[[0-9]+\])?: {form}")
    for form in (
        _OPENED_FOR,
        r"\S+ to (?P<name>\S+) on \S+",
        r"\+ \S+ \S+[:-](?P<name>[^\s:-]+)",
    )
)
_SU_SERVICES = frozenset({"su", "su-l"})
_GROUPS = "/etc/group"
_GROUP_PARTS, _USER_PARTS = 4, 7


class NewUser(NamedTuple):
    name: str
    user_id: int
    group_id: int
    shell: str

    @property
    def is_system_account(self) -> bool:
        """A program's account: no administrator rights, and nobody can sign in with it."""
        return (
            0 < self.user_id <= _LAST_SYSTEM_ID and self.group_id > 0 and self.shell in _NO_SIGN_IN
        )


class UnknownNameLine(NamedTuple):
    """A line of the SSH server about a name that does not exist. One process is one connection."""

    process: str
    is_refused_password: bool


class GroupMember(NamedTuple):
    name: str
    group: str


def unknown_name_line(log: str) -> UnknownNameLine | None:
    found = _UNKNOWN_NAME_LINE.search(log)
    return UnknownNameLine(found[1], found[2] is not None) if found else None


def new_user(log: str) -> NewUser | None:
    """None when the line of useradd cannot be read without doubt."""
    found = _NEW_USER.search(log.rstrip())
    if found is None:
        return None
    name, user_id, group_id, _, shell = found.groups()
    return NewUser(name, int(user_id), int(group_id), shell)


def makes_full_administrator(log: str) -> bool:
    """A line that cannot be read counts too when it holds a user id or group id of 0."""
    user = new_user(log)
    if user is None:
        return _ZERO_ID.search(log) is not None
    return user.user_id == 0 or user.group_id == 0


def may_be_su_to_root(log: str) -> bool:
    """Whether `su` opened a session for root. Also true for a line that cannot be read without
    doubt. Sign-ins and `sudo` are read, so they are not in doubt."""
    line = log.strip()
    if line.count(_OPENED) > 1:
        # A program chooses the name its line starts with, so one of these can be made up.
        return True
    session = _SESSION.fullmatch(line)
    if session is not None:
        return session["service"] in _SU_SERVICES and _is_root(session)
    found = next((found for form in _OLD_SU if (found := form.fullmatch(line))), None)
    return found is None or _is_root(found)


def _is_root(target: re.Match[str]) -> bool:
    values = target.groupdict()
    user_id = values.get("user_id")
    return values["name"] == ROOT or (user_id is not None and int(user_id) == 0)


def only_reads(command: str) -> bool:
    return _ONLY_READS.fullmatch(command) is not None


def ordered_packages(command: str) -> frozenset[str]:
    """The packages that the command installs by name. Empty for any other command."""
    found = _INSTALLS.fullmatch(command)
    names = frozenset(found[1].split()) if found else frozenset()
    return frozenset() if any(name.endswith(_REMOVES_AFTER_NAME) for name in names) else names


def edits_ssh_settings(command: str) -> bool:
    """An editor opened the settings of the SSH server, with no option and no other file."""
    return _EDITS_SSH_SETTINGS.fullmatch(command) is not None


def installed_package(log: str) -> str | None:
    found = _INSTALLED.fullmatch(log.strip())
    return found[1] if found else None


def adds_package(log: str) -> bool:
    """An installed or upgraded package. Wazuh uses the same rules for a removal."""
    line = log.strip()
    return installed_package(line) is not None or _UPGRADED.fullmatch(line) is not None


def removes_package(log: str) -> bool:
    return _REMOVED.fullmatch(log.strip()) is not None


def service_files(package: str) -> frozenset[str]:
    """The service files that count as the package's own."""
    folder = "/etc/systemd/system"
    return frozenset({f"{folder}/{package}.service", f"{folder}/{package}-server.service"})


def opens_shell(command: str) -> bool:
    """A full administrator shell. The commands inside it raise no alert."""
    return any(PurePosixPath(word).name in _SHELLS for word in command.split())


def hides_activity(command: str) -> bool:
    """The command empties, changes or moves logs, or stops what watches the machine."""
    return _changes_logs(command) or _stops_monitoring(command)


def _changes_logs(command: str) -> bool:
    if any(_is_log(word) for word in _REDIRECT.findall(command)):
        return True
    words = _words(command)
    names = {PurePosixPath(word).name for word in words}
    if names & _EMPTIES and any(_is_within(word, _AGENT) for word in words):
        return True
    if not any(_is_log(word) for word in words):
        return False
    return (
        bool(names & _EMPTIES)
        or "-delete" in words
        # After a change of folder the names of the files no longer show where they are.
        or ("cd" in names and bool(names & _WRITES))
        or any(
            _writes_log(words) or _replaces_log(words) for words in map(_words, _parts(command))
        )
        or _edits_with_perl(command)
    )


def _writes_log(words: list[str]) -> bool:
    """Whether tee, cp, dd or sed writes, in a command that names a log. They can also read one."""
    tool = _first_of(_WRITES, words)
    if tool is None:
        return False
    name = PurePosixPath(words[tool]).name
    options = [word for word in words[tool + 1 :] if word.startswith("-")]
    files = [word for word in words[tool + 1 :] if not word.startswith("-")]
    if name == "sed":
        # Its own text can hold a `;`, so the name of the log can be in another part.
        return any(_EDITS_IN_PLACE.fullmatch(word) for word in options)
    if name == "tee":
        return any(_is_log(word) for word in files)
    if name == "dd":
        return any(_is_log(word) for word in files if word.startswith("of="))
    if files and files[0] in _EMPTY_FILES:
        return True
    if any(word.startswith(("-t", "--target-directory")) for word in options):
        return any(_is_log(word.removeprefix("-t")) for word in options) or (
            bool(files) and _is_log(files[0])
        )
    return bool(files) and _is_log(files[-1])


def _replaces_log(words: list[str]) -> bool:
    """Whether ln, install or rsync puts an empty file somewhere, in a command that names a log."""
    tool = _first_of(_REPLACES, words)
    if tool is None:
        return False
    # `find` ends its command with a backslash.
    files = [word for word in words[tool + 1 :] if not word.startswith(("-", "\\"))]
    # Earlier names can be the values of options.
    source, target = files[-2:] if len(files) > 1 else ("", "")
    # A name without a folder can be a log, for example after `cd /var/log`.
    if source in _EMPTY_FILES and (_is_log(target) or not target.startswith("/")):
        return True
    # With options after the files, the last names can be their values. A file after a long option
    # can be a value too, as in `rsync --exclude-from /dev/null`.
    return any(
        source in _EMPTY_FILES
        and _is_log(target)
        and following.startswith("-")
        and not before.startswith("--")
        for before, source, target, following in zip(
            words[tool:], words[tool + 1 :], words[tool + 2 :], words[tool + 3 :], strict=False
        )
    )


def _edits_with_perl(command: str) -> bool:
    """Whether perl changes the files it reads, in a command that names a log."""
    without_programs = _QUOTED_PERL_PROGRAM.sub(r"\1 program", command)
    return any(_switches_edit_in_place(_words(part)) for part in _parts(without_programs))


def _switches_edit_in_place(words: list[str]) -> bool:
    tool = _first_of(frozenset({"perl"}), words)
    if tool is None:
        return False
    has_program = False
    for word in words[tool + 1 :]:
        if _PERL_EDITS_IN_PLACE.fullmatch(word):
            return True
        has_program = has_program or _PERL_PROGRAM.fullmatch(word) is not None
        if not has_program and not word.startswith("-"):
            # A script. What follows are its own options.
            return False
    return False


def _stops_monitoring(command: str) -> bool:
    words = _words(command)
    names = {PurePosixPath(word).name for word in words}
    if "journalctl" in names and any(word.startswith("--vacuum") for word in words):
        return True
    if "auditctl" in names and _AUDIT_OFF.search(" ".join(words)):
        return True
    if _removes_monitoring([_words(part) for part in _parts(command)]):
        return True
    return bool(names & _STOPS) and bool(_monitoring_in(words))


def _removes_monitoring(commands: list[list[str]]) -> bool:
    real = [words for words in commands if not _only_simulates(words)]
    if any(
        _uses_package_tool(words) and _REMOVES_UNUSED & set(words) and _removable(words)
        for words in real
    ):
        return True
    # The name can be in another command of the line than the tool, for example before `xargs` or
    # `"$_"`. So a name that is only looked at counts too when the line removes another package.
    removable = _removable([word for words in real for word in words])
    with_tool = [words for words in real if _uses_package_tool(words)]
    # In another command the same word means something else, as in `rm -r` and `grep -P`.
    removes = any(_REMOVES & set(words) for words in with_tool)
    return bool(with_tool) and (
        any(name.endswith(_REMOVES_AFTER_NAME) for name in removable)
        or bool(removable and removes)
    )


def _only_simulates(words: list[str]) -> bool:
    tool = _first_of(_PACKAGE_TOOLS, words)
    if tool is None:
        return False
    is_dpkg = PurePosixPath(words[tool]).name == "dpkg"
    simulates = _DPKG_SIMULATES if is_dpkg else _SIMULATES
    others = [word for word in words[tool + 1 :] if word not in simulates]
    return len(others) < len(words[tool + 1 :]) and all(
        word in _PLAIN_OPTIONS or _PLAIN_NAME.fullmatch(word) for word in others
    )


def _uses_package_tool(words: list[str]) -> bool:
    return _first_of(_PACKAGE_TOOLS, words) is not None


def _removable(words: list[str]) -> frozenset[str]:
    return frozenset(
        name for name in _monitoring_in(words) if not name.endswith(_INSTALLS_AFTER_NAME)
    )


def _monitoring_in(words: list[str]) -> frozenset[str]:
    """The names of programs and packages that watch the machine."""
    names = (PurePosixPath(word).name for word in words)
    return frozenset(name for name in names if _MONITORING.fullmatch(name.lstrip("^")))


def _first_of(tools: frozenset[str], words: list[str]) -> int | None:
    """The position of the first word that is one of these programs, with or without its folder."""
    return next(
        (number for number, word in enumerate(words) if PurePosixPath(word).name in tools), None
    )


def _parts(command: str) -> list[str]:
    """The single commands of a line, without what they redirect."""
    # A backslash at the end of a line continues the command on the next one.
    one_line = command.replace("\\\n", " ")
    return re.split(r"[;|&\n]+", _REDIRECTED.sub(" ", one_line))


def _words(command: str) -> list[str]:
    return [word for word in re.split(r"[\s;|&<>'\"]+", command) if word]


def _is_log(word: str) -> bool:
    return _is_within(word, _LOGS)


def _is_within(word: str, place: re.Pattern[str]) -> bool:
    """Also as the value of an option, and for other ways to write it, such as //var/log."""
    path = word.strip("'\"")
    if not path.startswith("/"):
        path = path.partition("=")[2]
    folder = posixpath.normpath("/" + path.lstrip("/"))
    return path.startswith("/") and place.match(folder) is not None


def makes_access_easier(diff: str, path: str = "") -> bool:
    """A new line, or one turned into a comment, makes it easier to sign in or be administrator."""
    removed, added = _changed_lines(diff)
    new = set(added) - set(removed)
    patterns = _MAKES_ACCESS_EASIER
    if _SUDOERS.fullmatch(path):
        patterns = (*patterns, _SUDO_RIGHT)
    if path in _ROOT_KEYS:
        patterns = (*patterns, _KEY)
    groups = ADMINISTRATOR_GROUPS | _GROUPS_NEAR_ADMINISTRATOR
    return (
        (path == _GROUPS and bool(_members(added, groups) - _members(removed, groups)))
        or any(pattern.match(line) for line in new for pattern in patterns)
        or (_SSH_SERVER_FILES.fullmatch(path) is not None and _accepts_passwords(removed, added))
    )


def _accepts_passwords(removed: list[str], added: list[str]) -> bool:
    """`PasswordAuthentication no` became a comment, and no other new line says the same."""
    comments = (line.lstrip("# \t") for line in set(added) - set(removed) if line.startswith("#"))
    return (
        any(_REFUSES_PASSWORDS.match(line) for line in removed)
        and any(_REFUSES_PASSWORDS.match(line) for line in comments)
        and not any(_REFUSES_PASSWORDS.match(line) for line in added)
    )


def new_group_members(diff: str) -> frozenset[GroupMember]:
    """Accounts that a change of /etc/group adds to an administrator group."""
    removed, added = _changed_lines(diff)
    return _members(added, ADMINISTRATOR_GROUPS) - _members(removed, ADMINISTRATOR_GROUPS)


def new_full_administrators(diff: str) -> frozenset[str]:
    """Accounts that a change of /etc/passwd gives user id 0."""
    removed, added = _changed_lines(diff)
    return _root_names(added) - _root_names(removed)


def changes_only_comments(diff: str) -> bool:
    """False for a diff with a line of another form, for example one that was cut off."""
    removed, added = _changed_lines(diff)
    changed = (*removed, *added)
    return (
        bool(changed)
        and _is_complete(diff)
        and all(not text or text.startswith("#") for text in changed)
    )


def is_hidden_diff(diff: str) -> bool:
    """Wazuh writes this for files with secrets, such as /etc/shadow."""
    return diff.strip() == _HIDDEN_DIFF


def only_adds_lines_of(diff: str, accounts: frozenset[str]) -> bool:
    """Every change is a new line of one of these accounts, as in /etc/passwd."""
    removed, added = _changed_lines(diff)
    return (
        bool(added)
        and not removed
        and _is_complete(diff)
        and all(line.partition(":")[0] in accounts for line in added)
    )


def _is_complete(diff: str) -> bool:
    """Only changed lines and their positions, so nothing was cut off."""
    others = (line for line in _lines(diff) if not line.startswith(("<", ">")) and line != "---")
    return all(_DIFF_POSITION.fullmatch(line) for line in others)


def _changed_lines(diff: str) -> tuple[list[str], list[str]]:
    lines = _lines(diff)
    removed = [line[1:].strip() for line in lines if line.startswith("<")]
    added = [line[1:].strip() for line in lines if line.startswith(">")]
    return removed, added


def _lines(diff: str) -> list[str]:
    """Only "\\n" ends a line in these files. Other characters may be part of a name."""
    return diff.removesuffix("\n").split("\n")


def _members(lines: list[str], groups: frozenset[str]) -> frozenset[GroupMember]:
    parts = (line.split(":") for line in lines)
    return frozenset(
        GroupMember(name=member, group=part[0])
        for part in parts
        if len(part) == _GROUP_PARTS and part[0] in groups
        for member in part[3].split(",")
        if member
    )


def _root_names(lines: list[str]) -> frozenset[str]:
    parts = (line.split(":") for line in lines)
    return frozenset(part[0] for part in parts if len(part) == _USER_PARTS and part[2] == "0")
