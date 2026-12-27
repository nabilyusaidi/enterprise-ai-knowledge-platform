#!/usr/bin/env bash
# Creates the passwords and certificates for the Wazuh lab. Run once, before the first start.
# Writes .env and local/ next to this script; git ignores both.
set -euo pipefail

INDEXER_IMAGE="wazuh/wazuh-indexer:4.14.12@sha256:0f2510adb97bd9fb7032138728c4cb71bc296824f6f399a7fd3412ff37b5dfcf"
CERTS_IMAGE="wazuh/wazuh-certs-generator:0.0.5@sha256:1be9f9abfb6a37ac7bd3d6d707e1b43589c2b81b23c01a46992e93832795abf9"
CERT_TOOL_VERSION="4.14"
DATA_VOLUME="wazuh_indexer-data"
# The indexer and dashboard images run as this user and must be able to read the private keys.
CONTAINER_UID=1000

cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077

fail() {
  echo "Setup stopped: $1" >&2
  exit 1
}

# 128 random bits. The prefix adds the upper case letter and symbol the Wazuh API asks for.
new_password() {
  local random
  random=$(openssl rand -hex 16) || fail "openssl could not create a password."
  echo "Wz1-$random"
}

# Prints the bcrypt hash of a password. The password goes in through the environment,
# so it does not show in the process list.
hash_password() {
  local output
  output=$(PASSWORD="$1" docker run --rm --env PASSWORD --entrypoint bash "$INDEXER_IMAGE" -c \
    'export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk
     bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -env PASSWORD')
  # shellcheck disable=SC2016 # the $ signs are part of the hash format
  grep --only-matching --extended-regexp '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$' <<<"$output" \
    || fail "the indexer image did not return a password hash."
}

[[ ! -e .env ]] || fail ".env already exists, so the setup is already done."
[[ ! -e local ]] || fail "local/ is left from a setup that did not finish. Delete it with sudo and run this again."
[[ "$(id -u)" == "$CONTAINER_UID" ]] || fail "run it as the user with id $CONTAINER_UID."
volumes=$(docker volume ls --quiet) || fail "Docker is not running."
if grep --quiet --line-regexp "$DATA_VOLUME" <<<"$volumes"; then
  fail "data from an earlier install exists (volume $DATA_VOLUME) and keeps its old passwords."
fi

mkdir -p local/certs

echo "Creating the certificates..."
docker run --rm --env "CERT_TOOL_VERSION=$CERT_TOOL_VERSION" --env CERT_TOOL_REPOSITORY=prod \
  --volume "$PWD/local/certs:/certificates/" \
  --volume "$PWD/config/certs.yml:/config/certs.yml:ro" \
  "$CERTS_IMAGE"

echo "Creating the passwords..."
indexer_password=$(new_password)
dashboard_password=$(new_password)
api_password=$(new_password)
enrolment_password=$(new_password)
lab_password=$(new_password)
cluster_key=$(openssl rand -hex 16)
indexer_hash=$(hash_password "$indexer_password")
dashboard_hash=$(hash_password "$dashboard_password")

cat >local/internal_users.yml <<USERS
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$indexer_hash"
  reserved: true
  backend_roles:
    - "admin"
  description: "Dashboard sign-in, and the manager when it sends alerts"

kibanaserver:
  hash: "$dashboard_hash"
  reserved: true
  description: "The dashboard's own connection to the indexer"
USERS

echo "$enrolment_password" >local/authd.pass

# Written last: .env marks a finished setup.
cat >local/env.tmp <<ENV
WAZUH_INDEXER_PASSWORD=$indexer_password
WAZUH_DASHBOARD_PASSWORD=$dashboard_password
WAZUH_API_PASSWORD=$api_password
WAZUH_CLUSTER_KEY=$cluster_key
WAZUH_LAB_PASSWORD=$lab_password
ENV
mv local/env.tmp .env

echo "Done. Start Wazuh with: docker compose up --detach"
