#!/usr/bin/env bash
# Writes a backup of the platform's database while it is running, then removes the oldest ones.
# Settings, from the environment: BACKUP_FOLDER, BACKUP_KEEP and BACKUP_TIME_LIMIT_SECONDS.
# Guide: docs/setup/backups.md
set -euo pipefail

DATABASE=knowledge
# Exactly the names this script gives, so no other file is ever removed.
NAMES='knowledge-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.dump'
# How long Docker may take on top of the time limit of the command it runs.
DOCKER_EXTRA_SECONDS=30

fail() {
  echo "Backup failed: $1" >&2
  exit 1
}

# The new file is good, so this must not read like a failed backup.
fail_after_saving() {
  echo "The backup $folder/$backup is saved, but $1" >&2
  exit 1
}

keep="${BACKUP_KEEP:-7}"
# shellcheck disable=SC2015 # fail must run when either check is not true
[[ "$keep" =~ ^[1-9][0-9]{0,3}$ ]] && ((keep <= 1000)) ||
  fail "BACKUP_KEEP must be a whole number from 1 to 1000."
time_limit="${BACKUP_TIME_LIMIT_SECONDS:-3600}"
# shellcheck disable=SC2015 # fail must run when either check is not true
[[ "$time_limit" =~ ^[1-9][0-9]{0,4}$ ]] && ((time_limit <= 86400)) ||
  fail "BACKUP_TIME_LIMIT_SECONDS must be a whole number from 1 to 86400."

# Before the change of folder, so a relative path means what the caller expects.
folder=$(realpath --canonicalize-missing -- "${BACKUP_FOLDER:-$(dirname "${BASH_SOURCE[0]}")/backups}") ||
  fail "BACKUP_FOLDER is not a usable path."
platform=$(realpath -- "$(dirname "${BASH_SOURCE[0]}")")
umask 077

errors=""
temporary=""
trap 'rm -f -- ${errors:+"$errors"} ${temporary:+"$temporary"}' EXIT
errors=$(mktemp) || fail "no temporary file could be made."

# Two limits: the inner one ends the command itself, the outer one a Docker that does not answer.
in_database() {
  timeout --foreground --kill-after=5 "$((time_limit + DOCKER_EXTRA_SECONDS))" \
    docker compose --file "$platform/compose.yaml" exec -T database timeout --kill-after=5 "$time_limit" "$@"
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
  fail "the database does not answer. Start it with: cd '$platform' && docker compose up --detach --wait"
# How many tables there are, and whether any of them has a row. The version of the migrations does
# not count, because a new empty database has it too.
content=$(in_database psql --username=postgres --dbname="$DATABASE" --no-psqlrc --no-align --tuples-only \
  --command="SELECT count(*), coalesce(bool_or(tablename <> 'alembic_version' AND query_to_xml(
    format('SELECT 1 FROM %I.%I LIMIT 1', schemaname, tablename), false, true, '')::text <> ''), false)
    FROM pg_tables WHERE schemaname = 'public'" </dev/null) ||
  fail "the tables could not be counted."
[[ "$content" =~ ^[0-9]+\|[tf]$ ]] || fail "the tables could not be counted."
[[ "$content" != 0\|* ]] || fail "the database has no tables, so there is nothing to back up."

mkdir --parents -- "$folder" || fail "the folder $folder could not be made."
# From here on every name is relative, so the folder that was checked is the one that is used.
cd -- "$folder" || fail "the folder $folder could not be opened."
# 2700 is as private: the extra digit comes from a shared parent folder, and chmod does not clear it.
[[ -O . && "$(stat --format=%a .)" =~ ^2?700$ ]] ||
  fail "other users may be able to read $folder. Make it private with: chmod 700 '$folder'
A Windows drive cannot be made private this way, so choose a folder outside /mnt."
exec {lock}<.
flock --nonblock "$lock" || fail "another backup is still running."
# Left by a run that was killed. The lock proves that nothing is writing them.
rm -f -- .knowledge-*.partial

temporary=$(mktemp .knowledge-XXXXXXXX.partial) || fail "no file could be made in $folder."
in_database pg_dump --username=postgres --dbname="$DATABASE" --format=custom \
  </dev/null >"$temporary" 2>"$errors" ||
  fail "$(explain $? BACKUP_TIME_LIMIT_SECONDS "the database could not be copied (see above).")"
# Reads the whole file, because the list of contents alone does not show a missing end.
in_database pg_restore --file=/dev/null <"$temporary" 2>"$errors" ||
  fail "$(explain $? BACKUP_TIME_LIMIT_SECONDS "the new file cannot be read back. Is the disk full?")"

backup="knowledge-$(date --utc +%Y%m%dT%H%M%SZ).dump"
[[ ! -e "$backup" ]] || fail "$folder/$backup already exists. Run the command again."
sync -- "$temporary" || fail "the new file could not be written to the disk."
mv -- "$temporary" "$backup" || fail "the new file could not be renamed."
temporary=""
# The new name must be on the disk too before an old file goes.
sync -- . || fail_after_saving "the folder could not be written to the disk. No old backup was removed."
echo "Saved $folder/$backup"

# Sorted by the date of the file, because the time in a name is wrong when the clock was. The new
# file never counts as old.
listed=$(find . -maxdepth 1 -type f -name "$NAMES" ! -name "$backup" -printf '%T@ %f\n' | LC_ALL=C sort --numeric-sort) ||
  fail_after_saving "the old backups could not be listed. None was removed."
older=()
largest=0
while read -r _ file; do
  [[ -n "$file" ]] || continue
  older+=("$file")
  size=$(stat --format=%s -- "$file") || fail_after_saving "$file could not be read. No old backup was removed."
  ((size <= largest)) || largest=$size
done <<<"$listed"
((${#older[@]} > 0)) || exit 0

# After a lost disk or a mistake, backups of what is left would push out the good ones.
new_size=$(stat --format=%s -- "$backup") || fail_after_saving "its size could not be read. No old backup was removed."
problem=""
[[ "$content" != *\|f ]] || problem="the database holds no rows"
[[ -n "$problem" ]] || ((new_size * 2 >= largest)) ||
  problem="the new backup is less than half the size of the largest earlier one"
if [[ -n "$problem" ]]; then
  echo "Warning: $problem. No old backup was removed.
Check the database. If this is right, move the old backups out of $folder yourself." >&2
  exit 0
fi
excess=$((${#older[@]} - (keep - 1)))
if ((excess > 0)); then
  rm -f -- "${older[@]:0:excess}" ||
    fail_after_saving "not every old one could be removed."
  echo "Removed $excess old backup(s). The newest $keep are kept."
fi
