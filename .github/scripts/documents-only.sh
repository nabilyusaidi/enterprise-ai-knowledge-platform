#!/usr/bin/env bash
# Prints "true" when a pull request changes only documents, and "false" for everything else.
# Runbooks and other files in samples/ are test data, so they do not count as documents.
set -euo pipefail

# On a pull request, GitHub checks out a merge commit: its first parent is main.
if ! git rev-parse --quiet --verify "HEAD^2" >/dev/null; then
  echo "false"
  exit 0
fi

# Without rename detection, a file moved into docs/ also counts as removed from its old place.
# Submodules always count, also when .gitmodules says to ignore them.
changed=$(git diff --name-only --no-renames --ignore-submodules=none "HEAD^1" HEAD)

if [[ -z "$changed" ]]; then
  echo "false"
  exit 0
fi

while IFS= read -r path; do
  case "$path" in
    docs/*.md | .github/*.md | README.md | CHANGELOG.md) ;;
    *)
      echo "false"
      exit 0
      ;;
  esac
done <<<"$changed"

echo "true"
