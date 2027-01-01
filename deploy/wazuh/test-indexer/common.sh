# shellcheck shell=bash
# Shared by start.sh and stop.sh.

DOCKER_LIMIT_SECONDS=60

# Every docker command goes through here, so none of them can hang.
# shellcheck disable=SC2032,SC2033 # timeout runs the real docker, not this function
docker() {
  timeout --kill-after=5 "$DOCKER_LIMIT_SECONDS" docker "$@"
}

fail() {
  echo "Stopped: $1" >&2
  exit 1
}

# Removes the container with its volumes, and its network. Fine when they do not exist.
remove_indexer() {
  local name=$1 left
  docker rm --force --volumes "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  left=$(docker ps --all --quiet --filter "name=^$name\$" &&
    docker network ls --quiet --filter "name=^$name\$") || return 1
  [[ -z "$left" ]]
}
