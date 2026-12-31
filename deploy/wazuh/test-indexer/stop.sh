#!/usr/bin/env bash
# Removes the test indexer that start.sh made, and the files with its passwords.
# Usage: deploy/wazuh/test-indexer/stop.sh <folder>
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR source=common.sh
source "$here/common.sh"

[[ $# -eq 1 ]] || { echo "Usage: $0 <folder>" >&2; exit 2; }
folder=$1
name=$(cat -- "$folder/container") || fail "$folder was not made by start.sh."
# Never remove a container that start.sh did not name.
[[ "$name" =~ ^ekp-test-indexer-[0-9a-f]{12}$ ]] || fail "$folder/container holds an unexpected name."

remove_indexer "$name" || fail "$name could not be removed. Is Docker running?"
# Only what start.sh writes. The name goes last, so that this can run again after a fault.
rm -rf -- "${folder:?}/work"
rm -f -- "${folder:?}/connection.json" "${folder:?}/ca.pem" "${folder:?}/container"
rmdir -- "${folder:?}" 2>/dev/null || echo "$folder is kept, because it holds other files."
echo "The test indexer $name is removed."
