#!/usr/bin/env bash
# Runs the migrations of an image against the running database, twice.
# Usage, with an empty database running: PLATFORM_IMAGE=<image> deploy/platform/check-migrations.sh
set -euo pipefail

RUN_LIMIT_SECONDS=120

cd "$(dirname "${BASH_SOURCE[0]}")"

fail() {
  echo "Check failed: $1" >&2
  exit 1
}

run_migrate() {
  timeout --kill-after=5 "$RUN_LIMIT_SECONDS" \
    docker compose --profile migrate run --rm --no-deps -T migrate "$@" 2>&1
}

# Only names are looked at, never values.
run_migrate python -c "
import os
raise SystemExit(any(f'DATABASE_{name}_PASSWORD' in os.environ for name in ('ADMIN', 'APP')))
" || fail "the migration container has a password it does not need, or it did not start."

first=$(run_migrate) || fail "the first run did not finish: $first"
[[ "$first" == *"Running upgrade"* ]] || fail "the first run changed nothing. Was the database empty? $first"

second=$(run_migrate) || fail "the second run did not finish: $second"
[[ "$second" == *"The database is up to date."* ]] || fail "the second run did not say it is up to date: $second"
[[ "$second" != *"Running upgrade"* ]] || fail "the second run changed something: $second"

echo "The migrations work: the first run updated the database, and the second changed nothing."
