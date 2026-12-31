#!/usr/bin/env bash
# Adds a person who may read only the alerts of one team, or gives that person a new password.
# Guide: docs/setup/live-search.md
#
# These settings are for the lab. Set them in the environment for another indexer.
set -euo pipefail
# Tracing, or a key file for curl, would make the passwords readable. A variable that came from
# outside would be passed on to curl.
set +x
unset SSLKEYLOGFILE password admin_password answer reply text

# The certificate names this host, so the name is checked although the address is another one.
SERVER_NAME="${INDEXER_SERVER_NAME:-wazuh.indexer}"
ADDRESS="${INDEXER_ADDRESS:-127.0.0.1:9200}"
CERTIFICATE_AUTHORITY="${INDEXER_CERTIFICATE_AUTHORITY:-$(dirname "${BASH_SOURCE[0]}")/local/certs/root-ca.pem}"
ADMIN_NAME="${INDEXER_ADMIN_NAME:-admin}"
MIN_PASSWORD_LENGTH=12

# Without this, [a-z] can also match capitals and letters with accents.
export LC_ALL=C

fail() {
  echo "Stopped: $1" >&2
  exit 1
}

# These go into a path and into JSON as they are.
check_name() {
  [[ "$2" =~ ^[a-z][a-z0-9_-]{0,62}$ ]] \
    || fail "the $1 may have small letters, digits, _ and -, and starts with a letter."
}

ask() {
  local answer
  read -r -p "$1: " answer || fail "no answer to \"$1\"."
  printf '%s' "$answer"
}

ask_password() {
  local answer
  # Without IFS= spaces at both ends would be lost.
  IFS= read -r -s -p "$1: " answer || fail "no answer to \"$1\"."
  echo >&2
  [[ -n "$answer" ]] || fail "the password is empty."
  [[ ! "$answer" =~ [[:cntrl:]] ]] || fail "the password has a character that cannot be typed."
  printf '%s' "$answer"
}

# For a text between double quotes, in JSON and in the settings of curl.
escape() {
  local text=${1//\\/\\\\}
  printf '%s' "${text//\"/\\\"}"
}

# call <user> <password> <method> <path> [<body>]
# Sets STATUS and ANSWER. The login and the body go in through standard input, so that they do
# not show in the process list.
call() {
  local reply code=0
  reply=$(
    {
      printf 'user = "%s:%s"\n' "$(escape "$1")" "$(escape "$2")"
      if [[ $# -gt 4 ]]; then
        printf 'header = "Content-Type: application/json"\n'
        printf 'data-raw = "%s"\n' "$(escape "$5")"
      fi
    } | curl --disable --config - --silent --show-error --noproxy '*' --proto '=https' \
      --connect-timeout 5 --max-time 30 --cacert "$CERTIFICATE_AUTHORITY" \
      --connect-to "$SERVER_NAME:443:$ADDRESS" --request "$3" \
      --write-out '\n%{http_code}' "https://$SERVER_NAME$4"
  ) || code=$?
  case "$code" in
    0) ;;
    60) fail "the certificate of the indexer does not check out." ;;
    *) fail "the indexer at $ADDRESS gave no answer (curl error $code)." ;;
  esac
  STATUS=${reply##*$'\n'}
  ANSWER=${reply%$'\n'*}
}

[[ -r "$CERTIFICATE_AUTHORITY" ]] || fail "cannot read $CERTIFICATE_AUTHORITY."

team=$(ask "Team label")
check_name "team label" "$team"
name=$(ask "User name")
check_name "user name" "$name"
admin_password=$(ask_password "Password of $ADMIN_NAME")

role="alerts_$team"
description="Reads only the alerts of $team"
api=/_plugins/_security/api

call "$ADMIN_NAME" "$admin_password" GET "$api/internalusers/$name"
case "$STATUS" in
  404) is_new=yes ;;
  200)
    is_new=no
    # Replacing another user would take away what that user may do now.
    [[ "$ANSWER" == *"\"description\":\"$description\""* ]] \
      || fail "the user $name exists and was not made for $team. Nothing was changed."
    echo "The user $name exists already and gets a new password."
    ;;
  401) fail "the indexer refused the password of $ADMIN_NAME." ;;
  *) fail "the indexer answered with status $STATUS when asked for the user." ;;
esac

rule="{\"term\":{\"agent.labels.team\":\"$team\"}}"
permissions="\"cluster_permissions\":[],\"index_permissions\":[{\"index_patterns\":[\"wazuh-alerts-*\"],\"dls\":\"$(escape "$rule")\""
call "$ADMIN_NAME" "$admin_password" GET "$api/roles/$role"
case "$STATUS" in
  404) ;;
  200)
    # Replacing another role would change what everyone who has it may do.
    [[ "$ANSWER" == "{\"$role\":{\"reserved\":false,\"hidden\":false,$permissions,\"fls\":[],\"masked_fields\":[],\"allowed_actions\":[\"read\"]}],\"tenant_permissions\":[],\"static\":false}}" ]] \
      || fail "the role $role exists with other rights. Nothing was changed."
    ;;
  *) fail "the indexer answered with status $STATUS when asked for the role." ;;
esac

# Wazuh lets every user write to an index with their own name. Under a second name, that index
# counts as an alert index: the user could add false alerts for any team, or stop every search.
remove_own_index=no
call "$ADMIN_NAME" "$admin_password" GET "$api/rolesmapping/own_index"
case "$STATUS" in
  404) ;;
  200)
    if [[ "$ANSWER" == *'"*"'* ]]; then
      echo "Every user may write to an index of their own, and could use it to add false alerts."
      remove_own_index=$(ask "Take this right away from all users? (yes or no)")
      [[ "$remove_own_index" == yes ]] || fail "a limited user is not safe with it. Nothing was changed."
    fi
    ;;
  *) fail "the indexer answered with status $STATUS when asked for the rights of all users." ;;
esac

password=$(ask_password "New password for $name")
[[ ${#password} -ge $MIN_PASSWORD_LENGTH ]] \
  || fail "the new password needs at least $MIN_PASSWORD_LENGTH characters."
[[ "$(ask_password "The new password again")" == "$password" ]] \
  || fail "the two passwords are not the same."

if [[ "$remove_own_index" == yes ]]; then
  call "$ADMIN_NAME" "$admin_password" DELETE "$api/rolesmapping/own_index"
  [[ "$STATUS" == 200 ]] || fail "the indexer kept the right of all users (status $STATUS)."
fi

# A second name can turn any index into an alert index, so somebody may have added one before.
call "$ADMIN_NAME" "$admin_password" GET "/_cat/indices/wazuh-alerts-*?h=index&expand_wildcards=all"
[[ "$STATUS" == 200 ]] || fail "the indexer answered with status $STATUS when asked for the alert indexes."
while read -r index; do
  [[ -z "$index" || "$index" =~ ^wazuh-alerts-4\.x-[0-9]{4}\.[0-9]{2}\.[0-9]{2}$ ]] \
    || fail "an index that Wazuh did not make counts as alerts: $index. Look at it. Delete it only when it holds no real alerts, then run this again. No user was added."
done <<<"$ANSWER"

call "$ADMIN_NAME" "$admin_password" PUT "$api/roles/$role" \
  "{$permissions,\"allowed_actions\":[\"read\"]}]}"
[[ "$STATUS" == 20[01] ]] || fail "the indexer refused the role $role (status $STATUS)."

# The role is named on the user. A list of users on the role would drop the others on it.
call "$ADMIN_NAME" "$admin_password" PUT "$api/internalusers/$name" \
  "{\"password\":\"$(escape "$password")\",\"description\":\"$description\",\"backend_roles\":[],\"opendistro_security_roles\":[\"$role\"]}"
[[ "$STATUS" != 400 ]] || fail "the indexer refused the user. The password may be too easy to guess."
[[ "$STATUS" == 20[01] ]] || fail "the indexer refused the user $name (status $STATUS)."

# Roles can also come from settings that this script does not know.
call "$name" "$password" GET "/_plugins/_security/authinfo"
if [[ "$STATUS" != 200 || "$ANSWER" != *"\"roles\":[\"$role\"]"* ]]; then
  [[ "$is_new" == yes ]] || fail "$name has the new password, but has other roles too. Take them away."
  call "$ADMIN_NAME" "$admin_password" DELETE "$api/internalusers/$name"
  [[ "$STATUS" == 200 ]] || fail "$name has other roles than $role. Delete that user now (status $STATUS)."
  fail "$name had other roles than $role, and was deleted again."
fi

call "$name" "$password" GET "/wazuh-alerts-*/_count"
[[ "$STATUS" == 200 && "$ANSWER" =~ \"count\":([0-9]+) ]] \
  || fail "the user was saved, but cannot search the alerts (status $STATUS)."
echo "Done. $name can read the alerts of $team: ${BASH_REMATCH[1]} at this moment."
