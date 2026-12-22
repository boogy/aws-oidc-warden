#!/usr/bin/env bash
# Prints true when $1 is the highest non-prerelease version tag on the remote, else false.
set -euo pipefail

version=$1
if [[ $version == *-* ]]; then
  echo false
  exit 0
fi

tags=$(git ls-remote --tags --refs --sort=-version:refname "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" 'v*')
highest=$(sed 's|.*refs/tags/||' <<<"$tags" | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed -n 1p || true)
if [[ -z $highest ]]; then
  echo "::error::no release tag found" >&2
  exit 1
fi

if [[ $highest == "$version" ]]; then
  echo true
else
  echo "::notice::latest stays on $highest" >&2
  echo false
fi
