#!/bin/sh
# GoReleaser build hook: use-signed-binary.sh <os> <arch> <binary path>
#
# The release workflow signs the macOS and Windows binaries in their own jobs
# and passes them in NULLIFY_SIGNED_DIR as <os>_<arch>/<binary name>. This hook
# copies that file over the fresh build, so the archives, checksums and
# provenance hold the signed binary. Without NULLIFY_SIGNED_DIR (a local
# snapshot) it does nothing. With it, a missing macOS or Windows binary stops
# the release: the archives must never hold a binary the signing jobs did not
# see.
set -eu

os="$1"
arch="$2"
target="$3"

if [ -z "${NULLIFY_SIGNED_DIR:-}" ]; then
  exit 0
fi

case "$os" in
  darwin|windows) ;;
  *) exit 0 ;;
esac

signed="${NULLIFY_SIGNED_DIR}/${os}_${arch}/$(basename "$target")"
if [ ! -f "$signed" ] || [ -L "$signed" ]; then
  echo "use-signed-binary: no regular file at ${signed}" >&2
  exit 1
fi

cp "$signed" "$target"
chmod 0755 "$target"
echo "use-signed-binary: ${os}/${arch} uses ${signed}"
