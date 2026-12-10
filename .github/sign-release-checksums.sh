#!/bin/sh
set -eu

test "$(git rev-parse "refs/tags/${RELEASE_TAG:?}")" = "$(git rev-parse HEAD)"
payload=$(mktemp)
trap 'rm -f "$payload"' EXIT
printf '%s\n' "$RELEASE_TAG" > "$payload"
cat "$1" >> "$payload"
cosign sign-blob --bundle="$2" --yes "$payload"
