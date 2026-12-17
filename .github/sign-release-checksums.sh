#!/bin/sh
set -eu

tag=${GORELEASER_CURRENT_TAG:?}
tag_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
head_commit=$(git rev-parse --verify HEAD)
test "$tag_commit" = "$head_commit"
payload=$(mktemp)
trap 'rm -f "$payload"' EXIT
printf '%s\n' "$tag" > "$payload"
cat "$1" >> "$payload"
sh "$(dirname "$0")/sign-blob.sh" "$payload" "$2"
