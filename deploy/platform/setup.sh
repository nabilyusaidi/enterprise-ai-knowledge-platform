#!/usr/bin/env bash
# Creates the passwords for the platform's database. Run once, before the first start.
# Writes .env next to this script; git ignores it.
set -euo pipefail

DATA_VOLUME="${COMPOSE_PROJECT_NAME:-knowledge-platform}_database-data"

cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077

fail() {
  echo "Setup stopped: $1" >&2
  exit 1
}

# 192 random bits, as letters and digits only, so the value is safe in every file format.
new_password() {
  openssl rand -hex 24 || fail "openssl could not create a password."
}

[[ ! -e .env ]] || fail ".env already exists, so the setup is already done."
port="${DATABASE_PORT:-5442}"
# shellcheck disable=SC2015 # fail must run when either check is not true
[[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port <= 65535)) ||
  fail "DATABASE_PORT must be a whole number from 1 to 65535."
volumes=$(docker volume ls --quiet) || fail "Docker is not running."
if grep --quiet --line-regexp --fixed-strings "$DATA_VOLUME" <<<"$volumes"; then
  fail "data from an earlier install exists (volume $DATA_VOLUME) and keeps its old passwords.
Put the old .env back, or delete ALL DATA with this command and run the setup again:
  cd '$PWD' && DATABASE_ADMIN_PASSWORD=x DATABASE_OWNER_PASSWORD=x DATABASE_APP_PASSWORD=x docker compose down --volumes"
fi

admin_password=$(new_password)
owner_password=$(new_password)
app_password=$(new_password)

# Written under another name first, so .env always marks a finished setup.
temporary=$(mktemp .env.XXXXXX)
trap 'rm -f "$temporary"' EXIT
cat >"$temporary" <<ENV
DATABASE_HOST=127.0.0.1
DATABASE_PORT=$port
DATABASE_NAME=knowledge
DATABASE_SSL_MODE=disable
DATABASE_ADMIN_PASSWORD=$admin_password
DATABASE_OWNER_PASSWORD=$owner_password
DATABASE_APP_PASSWORD=$app_password
ENV
mv "$temporary" .env

echo "Done. Start the database with: docker compose up --detach --wait"
