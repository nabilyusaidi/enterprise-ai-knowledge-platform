#!/usr/bin/env bash
# Puts a backup into an empty database. Restores everything or nothing.
# Usage: deploy/platform/restore.sh <backup file>
# Setting, from the environment: RESTORE_TIME_LIMIT_SECONDS.
# Guide: docs/setup/backups.md
set -euo pipefail

DATABASE=knowledge
OWNER=knowledge_owner
# How long Docker may take on top of the time limit of the command it runs.
DOCKER_EXTRA_SECONDS=30

fail() {
  echo "Restore failed: $1" >&2
  exit 1
}

[[ $# -eq 1 ]] || { echo "Usage: $0 <backup file>" >&2; exit 2; }
time_limit="${RESTORE_TIME_LIMIT_SECONDS:-7200}"
# shellcheck disable=SC2015 # fail must run when either check is not true
[[ "$time_limit" =~ ^[1-9][0-9]{0,4}$ ]] && ((time_limit <= 86400)) ||
  fail "RESTORE_TIME_LIMIT_SECONDS must be a whole number from 1 to 86400."
[[ -f "$1" && -r "$1" ]] || fail "$1 is not a file that can be read."
# Before the change of folder, so a relative path means what the caller expects.
backup=$(realpath -- "$1")
# Opened once, so the file that was checked is the one that is restored.
exec {opened}<"$backup" || fail "$backup could not be opened."
content="/proc/self/fd/$opened"
read -r file_owner file_mode < <(stat --dereference --format='%u %a' "$content") ||
  fail "$backup could not be checked."
# shellcheck disable=SC2015 # fail must run when either check is not true
[[ -f "$content" && "$file_owner" == "$EUID" ]] && (((8#$file_mode & 8#022) == 0)) ||
  fail "$backup must be your own file, and others must not be able to change it. Nothing was changed.
A backup can run commands in the database. If you trust this one, make a private copy and restore that:
  install --mode=600 '$backup' ~/trusted.dump
A file on a Windows drive never passes, so put the copy outside /mnt."
cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077

errors=""
restoring=""
session="knowledge-restore-$$-$RANDOM"
# Ending this script, for example with Ctrl+C, does not end pg_restore in the container. It could
# still finish and save, so its session is ended here. Twice, because it may only just be starting.
clean_up() {
  local end="SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = '$session'"
  if [[ -n "$restoring" ]]; then
    time_limit=10
    { run_sql "$end" && sleep 1 && run_sql "$end"; } >/dev/null 2>&1 ||
      echo "The restore may still be running in the database. Restart it with: cd '$PWD' && docker compose restart database" >&2
  fi
  rm -f -- ${errors:+"$errors"}
}
trap clean_up EXIT
errors=$(mktemp) || fail "no temporary file could be made."

# Two limits: the inner one ends the command itself, the outer one a Docker that does not answer.
in_database() {
  timeout --foreground --kill-after=5 "$((time_limit + DOCKER_EXTRA_SECONDS))" \
    docker compose exec -T database timeout --kill-after=5 "$time_limit" "$@"
}

# As the owner of the database, never as the administrator: a backup holds code, such as the check
# of a table, and that code runs with the rights of the account that restores it.
run_sql() {
  in_database psql --username="$OWNER" --dbname="$DATABASE" --no-psqlrc --quiet --no-align \
    --tuples-only --set=ON_ERROR_STOP=1 --single-transaction --command="$1" </dev/null
}

# Says which part went wrong. A database tool starts its own messages with its name, and the lines
# after them can repeat stored rows, so only those first lines are shown.
explain() {
  local status=$1 limit_setting=$2 problem=$3
  if ((status == 124 || status == 137)); then
    echo "it was stopped, most likely after the time limit of $time_limit seconds. Raise $limit_setting for a large database."
  elif grep -E '^pg_(dump|restore): ' "$errors" >&2; then
    echo "$problem"
  else
    head --lines=3 "$errors" >&2
    echo "Docker could not run the command or save its output (see above)."
  fi
}

# Over TCP, because the very first start runs a temporary server that listens on a socket only.
in_database pg_isready --quiet --host=127.0.0.1 </dev/null ||
  fail "the database does not answer. Start it with: cd '$PWD' && docker compose up --detach --wait"
tables=$(run_sql "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')") ||
  fail "the tables could not be counted. Nothing was changed."
# A name of its own each time, so this works again when an earlier database is still there.
aside="${DATABASE}_old_$(date +%Y%m%d_%H%M%S)"
[[ "$tables" == 0 ]] || fail "the database already has tables. Nothing was changed.
To restore anyway, stop the API and the worker, set the current database aside under another name, and run this again:
  cd '$PWD' && docker compose exec -T database psql --username=postgres --set=ON_ERROR_STOP=1 --command='ALTER DATABASE knowledge RENAME TO $aside' --command='CREATE DATABASE knowledge OWNER knowledge_owner'"

list=$(in_database pg_restore --list <"$content" 2>"$errors") ||
  fail "$(explain $? RESTORE_TIME_LIMIT_SECONDS "$backup cannot be read as a backup. Try another backup.")
Nothing was changed."
# The setup already installed the extension as the administrator, so the owner may not comment on it.
list=$(grep --invert-match -E '^[0-9]+; [0-9]+ [0-9]+ COMMENT - EXTENSION vector ?$' <<<"$list") ||
  fail "$backup is empty. Nothing was changed. Try another backup."

# pg_restore leaves out who may connect to the database itself. These are the rights that the first
# migration gives. They come first, so the rows are never open to more accounts than before.
run_sql "REVOKE ALL ON DATABASE $DATABASE FROM PUBLIC; GRANT CONNECT ON DATABASE $DATABASE TO knowledge_app" ||
  fail "the rights on the database could not be set. It is still empty."
# Bash gives pg_restore the list as a file, because the backup itself comes in as the input.
restoring=yes
in_database bash -c 'pg_restore --use-list=<(printf "%s\n" "$1") "${@:2}"' restore "$list" \
  --username="$OWNER" --dbname="dbname=$DATABASE application_name=$session" --single-transaction --exit-on-error \
  <"$content" 2>"$errors" ||
  fail "$(explain $? RESTORE_TIME_LIMIT_SECONDS "the database refused the backup (see above).")
Unless Docker itself failed, the database is still empty. Solve the cause and run this again, or try another backup."
restoring=""

echo "Restored $backup"
echo "Now update the tables, in case the backup is older than the code. See docs/setup/database.md."
