#!/usr/bin/env bash
# Lets the worker of an image read the samples into the running database, and checks the result.
# Usage, with an empty but migrated database running, because the samples stay in it:
#   PLATFORM_IMAGE=<image> deploy/platform/check-worker.sh --store-samples
# CI may leave out the flag. The worker must not store documents, so those are counted too.
set -euo pipefail

START_LIMIT_SECONDS=90
DOCKER_LIMIT_SECONDS=90
EXPECTED="110 alerts, 7 assets, 0 documents"
FLAG="--store-samples"

fail() {
  echo "Check failed: $1" >&2
  exit 1
}

(($# == 0)) || [[ $# -eq 1 && "$1" == "$FLAG" ]] || { echo "Usage: $0 [$FLAG]" >&2; exit 2; }
[[ $# -eq 1 || -n "${CI:-}" ]] ||
  fail "this stores the samples in your database, and they stay there. Add $FLAG to allow that."

cd "$(dirname "${BASH_SOURCE[0]}")"
# Chosen here, so the clean-up finds the container even when its start is cut off.
container="worker-check-$$-$RANDOM"

# Every docker command below goes through here, so none of them can hang or wait for a keyboard.
# shellcheck disable=SC2032,SC2033 # timeout runs the real docker, not this function
docker() {
  timeout --kill-after=5 "$DOCKER_LIMIT_SECONDS" docker "$@" </dev/null
}

clean_up() {
  local result=$?
  if ((result != 0)) && docker inspect "$container" >/dev/null 2>&1; then
    echo "The worker's log:" >&2
    docker logs --tail 50 "$container" >&2 || true
  fi
  docker rm --force --volumes "$container" >/dev/null 2>&1 || true
}
trap clean_up EXIT

query() {
  docker compose exec -T database psql --host=127.0.0.1 --username=knowledge_app \
    --dbname=knowledge --no-password --no-align --tuples-only --command="$1" ||
    fail "the database gives no answer. Is it running, with its tables?"
}

count_stored() {
  query "SELECT count(*) FILTER (WHERE source = 'wazuh') || ' alerts, '
    || count(*) FILTER (WHERE source = 'assets') || ' assets, '
    || (SELECT count(*) FROM documents) || ' documents' FROM records"
}

rows=$(query "SELECT (SELECT count(*) FROM records) + (SELECT count(*) FROM documents)
  + (SELECT count(*) FROM connector_positions)")
[[ "$rows" == 0 ]] || fail "the database is not empty, so nothing was started."

docker compose --profile worker run --detach --no-deps -T --name "$container" worker >/dev/null ||
  fail "the worker did not start."

deadline=$((SECONDS + START_LIMIT_SECONDS))
while true; do
  found=$(count_stored)
  [[ "$found" != "$EXPECTED" ]] || break
  state=$(docker inspect --format '{{.State.Status}}, {{.RestartCount}} restarts' "$container") ||
    fail "the worker is gone."
  [[ "$state" == "running, 0 restarts" ]] || fail "the worker stopped by itself: $state."
  ((SECONDS < deadline)) || fail "after $START_LIMIT_SECONDS seconds there are $found, not $EXPECTED."
  sleep 1
done

# Only names are looked at, never values.
docker exec "$container" python -c "
import os
raise SystemExit(any(f'DATABASE_{name}_PASSWORD' in os.environ for name in ('ADMIN', 'OWNER')))
" || fail "the worker has a password it does not need."

docker exec "$container" python -c "
import errno
try:
    open('/samples/wazuh/new', 'w')
except OSError as error:
    raise SystemExit(error.errno != errno.EROFS)
raise SystemExit(1)
" || fail "the samples are not mounted read-only."

docker stop --time 60 "$container" >/dev/null || fail "the worker did not stop."
status=$(docker inspect --format '{{.State.ExitCode}}' "$container") || fail "the worker is gone."
[[ "$status" == 0 ]] || fail "the worker ended with $status when it was asked to stop."
found=$(count_stored)
[[ "$found" == "$EXPECTED" ]] || fail "after the stop there are $found, not $EXPECTED."

echo "The worker of the image works: it stored $EXPECTED from read-only samples and stopped cleanly."
