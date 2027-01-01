#!/usr/bin/env bash
# Starts a temporary Wazuh indexer for tests, with its security on, two groups and their users.
# Usage: deploy/wazuh/test-indexer/start.sh <new folder>
# The folder gets connection.json, which holds passwords. stop.sh <folder> removes everything.
set -euo pipefail

IMAGE="wazuh/wazuh-indexer:4.14.12@sha256:0f2510adb97bd9fb7032138728c4cb71bc296824f6f399a7fd3412ff37b5dfcf"
TEMPLATE_URL="https://raw.githubusercontent.com/wazuh/wazuh/v4.14.12/extensions/elasticsearch/7.x/wazuh-template.json"
TEMPLATE_SHA256="b2d182f49cc68957849e77fd2d79528fd2273ebaec1106c9661c9e320577a089"
PULL_LIMIT_SECONDS=300
START_LIMIT_SECONDS=150
# The name in the certificate, as in the lab.
SERVER_NAME="wazuh.indexer"
SUBJECT="/C=US/L=California/O=Wazuh/OU=Wazuh"
CONFIG=usr/share/wazuh-indexer/config
USERS=(admin everything limited nobody)

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR source=common.sh
source "$here/common.sh"
umask 077

[[ $# -eq 1 ]] || { echo "Usage: $0 <new folder>" >&2; exit 2; }
[[ ! -e "$1" ]] || fail "$1 already exists. Give a new folder."
mkdir -- "$1" || fail "could not create the folder $1."
folder=$(cd -- "$1" && pwd)

name=""
clean_up() {
  local result=$?
  # A second Ctrl+C must not stop the clean-up.
  trap '' INT TERM HUP
  ((result != 0)) || return 0
  # Work in the background could still add files or create the network.
  # shellcheck disable=SC2046 # one process id per word
  kill $(jobs -p) 2>/dev/null || true
  wait || true
  if [[ -n "$name" ]]; then
    echo "The indexer's log:" >&2
    docker logs --tail 40 "$name" >&2 || true
    if ! remove_indexer "$name"; then
      echo "The container or network $name could not be removed. Run stop.sh $folder" >&2
      exit "$result"
    fi
  fi
  # This run created the folder.
  rm -rf -- "${folder:?}/work"
  rm -f -- "${folder:?}/connection.json" "${folder:?}/ca.pem" "${folder:?}/container"
  rmdir -- "${folder:?}" || true
}
trap clean_up EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

[[ "$folder" != *[\"\\]* && "$folder" != *[[:cntrl:]]* ]] ||
  fail "the path of the folder has a character that connection.json cannot hold."

random=$(openssl rand -hex 6) || fail "openssl could not create a name."
name="ekp-test-indexer-$random"
# Written before the start, so that stop.sh works after a start that was killed.
echo "$name" >"$folder/container"

work="$folder/work"
mkdir -p "$work/$CONFIG/certs" "$work/$CONFIG/opensearch-security"

get_template() {
  # --disable: the settings file of the user must not change these calls.
  curl --disable --fail --silent --show-error --location --retry 3 --connect-timeout 10 --max-time 30 \
    --output "$work/template.json" "$TEMPLATE_URL" || return 1
  echo "$TEMPLATE_SHA256  $work/template.json" | sha256sum --check --quiet
}

# sign <name> <extension> <serial number>: a key and a certificate from the test authority.
sign() {
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$work/$1.key" -out "$work/$1.csr" -subj "$SUBJECT/CN=$1" 2>/dev/null &&
    openssl x509 -req -in "$work/$1.csr" -CA "$folder/ca.pem" -CAkey "$work/ca.key" \
      -set_serial "$3" -days 2 -out "$work/$1.pem" -extfile <(echo "$2") 2>/dev/null
}

make_certificates() {
  # Like the authority that Wazuh's own tool makes, this one has no key usage extension.
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -keyout "$work/ca.key" -out "$folder/ca.pem" -subj "/OU=Wazuh/O=Wazuh/L=California" \
    -config <(printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=ext' '[dn]' \
      '[ext]' 'basicConstraints=critical,CA:true' 'subjectKeyIdentifier=hash') \
    2>/dev/null || return 1
  sign "$SERVER_NAME" "subjectAltName=DNS:$SERVER_NAME" 2 && sign admin "basicConstraints=CA:false" 3
}

prepare_docker() {
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    # shellcheck disable=SC2033 # timeout runs the real docker, not the function
    timeout --kill-after=5 "$PULL_LIMIT_SECONDS" docker pull --quiet "$IMAGE" >/dev/null || return 1
  fi
  docker network create "$name" >/dev/null
}

get_template & template_job=$!
make_certificates & certificates_job=$!
prepare_docker & docker_job=$!
wait "$certificates_job" || fail "openssl could not make the certificates."
wait "$template_job" || fail "the index template could not be downloaded, or is not the expected file."
wait "$docker_job" || fail "Docker could not get the image or create the network."

mv "$work/$SERVER_NAME.pem" "$work/$SERVER_NAME.key" "$work/$CONFIG/certs/"
cp "$folder/ca.pem" "$work/$CONFIG/certs/root-ca.pem"
cp "$here/../config/indexer.yml" "$work/$CONFIG/opensearch.yml"
cp "$here"/{roles,roles_mapping,internal_users}.yml "$work/$CONFIG/opensearch-security/"

# Port 0 lets Docker pick a free one. Open to this machine only.
docker create --name "$name" --network "$name" --publish 127.0.0.1:0:9200 \
  --memory 1300m --memory-swap 1300m --pids-limit 1024 --security-opt no-new-privileges \
  --env "OPENSEARCH_JAVA_OPTS=-Xms512m -Xmx512m" "$IMAGE" >/dev/null ||
  fail "the container could not be created."
# Copied in and not mounted: the files stay private, and belong to the user in the container
# whatever the user here is.
(cd "$work" && find "$CONFIG" -type f -print0 |
  tar --create --null --files-from=- --owner=1000 --group=1000 --numeric-owner) |
  docker cp - "$name:/" >/dev/null || fail "the settings could not be copied into the container."
docker start "$name" >/dev/null || fail "the container did not start."

address=$(docker port "$name" 9200/tcp) || fail "the container stopped at once."
port=${address##*:}
[[ "$port" =~ ^[0-9]+$ ]] || fail "Docker gave no port."
base="https://$SERVER_NAME:$port"

request() {
  curl --disable --noproxy '*' --fail --silent --show-error --max-time 20 --cacert "$folder/ca.pem" \
    --resolve "$SERVER_NAME:$port:127.0.0.1" "$@"
}

# The administrator certificate works before there is any user.
as_owner() {
  request --cert "$work/admin.pem" --key "$work/admin.key" \
    --header "Content-Type: application/json" "$@"
}

deadline=$((SECONDS + START_LIMIT_SECONDS))
until as_owner --output /dev/null "$base/_plugins/_security/api/rolesmapping/read_all_alerts" 2>/dev/null; do
  ((SECONDS < deadline)) || fail "the indexer was not ready within $START_LIMIT_SECONDS seconds."
  running=$(docker ps --quiet --filter "name=^$name\$") || fail "Docker does not answer."
  [[ -n "$running" ]] || fail "the indexer stopped."
  sleep 0.5
done

declare -A passwords
for user in "${USERS[@]}"; do
  random=$(openssl rand -hex 16) || fail "openssl could not create a password."
  passwords[$user]="Wz1-$random"
done

# The passwords go in through standard input, so they do not show in the process list.
# One after another: two changes to the same settings at once can refuse each other.
for user in "${USERS[@]}"; do
  printf '{"password": "%s"}' "${passwords[$user]}" |
    as_owner --output /dev/null --request PUT --data @- \
      "$base/_plugins/_security/api/internalusers/$user" || fail "the user $user could not be added."
done
as_owner --output /dev/null --request PUT --data "@$work/template.json" "$base/_template/wazuh" ||
  fail "the index template was refused."

# The new users have to work before the tests start.
for user in "${USERS[@]}"; do
  until printf 'user = "%s:%s"\n' "$user" "${passwords[$user]}" |
    request --config - --output /dev/null "$base/_plugins/_security/authinfo" 2>/dev/null; do
    ((SECONDS < deadline)) || fail "the user $user cannot sign in."
    sleep 0.2
  done
done

users=""
for user in "${USERS[@]}"; do
  users+=$(printf '%s"%s": {"name": "%s", "password": "%s"}' \
    "${users:+, }" "$user" "$user" "${passwords[$user]}")
done
printf '{"url": "https://127.0.0.1:%s", "certificate_authority": "%s", "server_name": "%s", "container": "%s", "users": {%s}}\n' \
  "$port" "$folder/ca.pem" "$SERVER_NAME" "$name" "$users" >"$work/connection.json"
# Moved into place in one step: this file marks a finished start.
mv "$work/connection.json" "$folder/connection.json"
# The keys of the authority and the administrator are not needed any more.
rm -rf -- "${folder:?}/work"

echo "The test indexer is ready after $SECONDS seconds: $folder/connection.json"
