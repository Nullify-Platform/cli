#!/bin/sh
# build-pkg.sh <version> <darwin amd64 binary> <darwin arm64 binary> <output pkg>
#
# Builds the macOS installer: a universal nullify in /opt/nullify/bin, owned by
# root, and a /usr/local/bin/nullify link. With APP_IDENTITY set it first signs
# both thin binaries in place (Developer ID Application, hardened runtime,
# secure timestamp), so the release archives hold the same signed binaries.
# With INSTALLER_IDENTITY set it signs the pkg (Developer ID Installer).
# Notarization and stapling are separate steps of the release workflow.
set -eu

if [ $# -ne 4 ]; then
  echo "usage: build-pkg.sh <version> <darwin amd64 binary> <darwin arm64 binary> <output pkg>" >&2
  exit 2
fi

version="$1"
amd64_bin="$2"
arm64_bin="$3"
output="$4"
here=$(cd "$(dirname "$0")" && pwd)

if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "build-pkg: the version must be major.minor.patch, not ${version}" >&2
  exit 2
fi

if [ -n "${APP_IDENTITY:-}" ]; then
  for bin in "$amd64_bin" "$arm64_bin"; do
    codesign --force --options runtime --timestamp --identifier ai.nullify.cli \
      --sign "$APP_IDENTITY" "$bin"
    codesign --verify --strict --verbose=2 "$bin"
  done
fi

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
payload="${stage}/payload"
mkdir -p "${payload}/opt/nullify/bin" "${stage}/packages"
chmod 0755 "$payload" "${payload}/opt" "${payload}/opt/nullify" "${payload}/opt/nullify/bin"

# lipo keeps the signature of each thin binary, so the universal binary has
# the same code directory hashes that notarization records.
lipo -create -output "${payload}/opt/nullify/bin/nullify" "$amd64_bin" "$arm64_bin"
chmod 0755 "${payload}/opt/nullify/bin/nullify"
if [ -n "${APP_IDENTITY:-}" ]; then
  codesign --verify --strict --verbose=2 "${payload}/opt/nullify/bin/nullify"
fi

pkgbuild --root "$payload" --scripts "${here}/scripts" --identifier ai.nullify.cli \
  --version "$version" --install-location / --ownership recommended \
  "${stage}/packages/nullify-cli-component.pkg"
productbuild --distribution "${here}/distribution.xml" --package-path "${stage}/packages" \
  --version "$version" "${stage}/unsigned.pkg"

if [ -n "${INSTALLER_IDENTITY:-}" ]; then
  productsign --timestamp --sign "$INSTALLER_IDENTITY" "${stage}/unsigned.pkg" "$output"
  pkgutil --check-signature "$output"
else
  cp "${stage}/unsigned.pkg" "$output"
fi
echo "build-pkg: wrote ${output}"
