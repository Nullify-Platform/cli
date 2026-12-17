#!/bin/sh
# usage: sign-blob.sh <file> <bundle>
# Signs file with the Sigstore identity of the workflow. GoReleaser runs its
# signers at the same time, and two cosign processes that write one TUF cache
# can fail, so each has its own cache. A failed attempt starts with an empty one.
set -eu

attempts=4
attempt=1
while :; do
  TUF_ROOT=$(mktemp -d)
  export TUF_ROOT
  if cosign sign-blob --bundle="$2" --yes "$1"; then
    rm -rf "$TUF_ROOT"
    exit 0
  fi
  rm -rf "$TUF_ROOT"
  if [ "$attempt" -ge "$attempts" ]; then
    echo "::error::cosign did not sign $1 in $attempts attempts." >&2
    exit 1
  fi
  sleep $((attempt * ${SIGN_RETRY_SECONDS:-10}))
  attempt=$((attempt + 1))
done
