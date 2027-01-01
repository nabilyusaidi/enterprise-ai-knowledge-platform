#!/usr/bin/env bash
# Starts an image the way it should run, and checks that it works.
# Usage: deploy/platform/check-image.sh <image>
set -euo pipefail

START_LIMIT_SECONDS=60
DELIBERATE_MISTAKE=1
DOCKER_LIMIT_SECONDS=60
RESTRICTIONS=(--read-only --cap-drop ALL --security-opt no-new-privileges --memory 512m --pids-limit 128)

[[ $# -eq 1 ]] || { echo "Usage: $0 <image>" >&2; exit 2; }
image=$1
container=""

# Every docker command below goes through here, so none of them can hang.
# shellcheck disable=SC2032,SC2033 # timeout runs the real docker, not this function
docker() {
  timeout --kill-after=5 "$DOCKER_LIMIT_SECONDS" docker "$@"
}

clean_up() {
  local result=$?
  if [[ -n "$container" ]]; then
    if ((result != 0)); then
      echo "The container's log:" >&2
      docker logs --tail 50 "$container" >&2 || true
    fi
    docker rm --force --volumes "$container" >/dev/null || true
  fi
}
trap clean_up EXIT

fail() {
  echo "Check failed: $1" >&2
  exit 1
}

# Port 0 lets Docker pick a free one. Open to this machine only.
# --rm is not used: a container that stops early must keep its log.
container=$(docker run --detach "${RESTRICTIONS[@]}" --publish 127.0.0.1:0:8000 "$image")
address=$(docker port "$container" 8000/tcp) || fail "the container stopped at once."

deadline=$((SECONDS + START_LIMIT_SECONDS))
until answer=$(curl --fail --silent --max-time 5 "http://$address/health"); do
  ((SECONDS < deadline)) || fail "/health did not answer within $START_LIMIT_SECONDS seconds."
  sleep 1
done
[[ "$answer" == '{"status":"ok"}' ]] || fail "/health answered: $answer"

# The image's own health check, which Docker runs inside the container.
until [[ -n "$(docker ps --quiet --filter "id=$container" --filter health=healthy)" ]]; do
  ((SECONDS < deadline)) || fail "Docker does not report the container as healthy."
  sleep 1
done

# The user of the first process, read from the running container.
user_id=$(docker exec "$container" python -c "import os; print(os.stat('/proc/1').st_uid)")
[[ "$user_id" =~ ^[0-9]+$ && "$user_id" != 0 ]] || fail "the process runs as user $user_id."

docker exec "$container" python -c "
from importlib.util import find_spec
raise SystemExit(any(find_spec(name) for name in ('pytest', 'ruff', 'importlinter')))
" || fail "packages for development are in the image."

# Without settings the migration command must stop with its own message, not a crash.
status=0
message=$(docker run --rm "${RESTRICTIONS[@]}" --network none "$image" \
  python -m knowledge_platform.storage.migrate 2>&1) || status=$?
[[ $status -eq 1 && "$message" == *"DATABASE_HOST: is missing"* ]] ||
  fail "the migration command ended with $status: $message"

echo "The image works: /health answers, Docker reports it healthy, and it runs as user $user_id."
