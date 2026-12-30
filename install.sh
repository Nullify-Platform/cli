#!/bin/sh
# Nullify CLI installer
# Usage: curl -sSfL https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh | sh
set -e

REPO="Nullify-Platform/cli"
BINARY_NAME="nullify"
# The release workflow signs checksums.txt with this GitHub Actions identity.
SIGNER_IDENTITY="https://github.com/${REPO}/.github/workflows/release.yml@refs/heads/main"
SIGNER_ISSUER="https://token.actions.githubusercontent.com"

usage() {
  cat <<'EOF'
Usage: install.sh [--host <instance>] [--version <tag>] [--base-url <url>]
                  [--require-signature]

Installs the Nullify CLI. Without --version it installs the latest release.
It always checks the archive against the release's SHA-256 checksums. When
cosign is installed, it also checks the Sigstore signature of the checksums.

Options:
  --host <instance>     Save your Nullify instance, for example acme.nullify.ai
                        or https://api.nullify.example.com for a self-hosted
                        install
  --version <tag>       Install this release instead of the latest, for
                        example v1.2.3
  --base-url <url>      Download from an internal copy of the releases instead
                        of GitHub: <url>/<tag>/<file>, with the file names of
                        the GitHub release. It needs https and --version
  --require-signature   Stop unless cosign is installed and the checksums
                        signature verifies
  -h, --help            Show this help

Environment:
  GITHUB_TOKEN              If set, sent to the GitHub API when looking up the
                            latest release, so shared CI IPs are not rate
                            limited
  NULLIFY_CLI_DOWNLOAD_URL  Default of --base-url
EOF
}

# Print an error and the usage, then exit.
usage_error() {
  echo "Error: $1" >&2
  echo "" >&2
  usage >&2
  exit 1
}

# Detect OS
detect_os() {
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  case "$os" in
    linux)  echo "linux" ;;
    darwin) echo "darwin" ;;
    mingw*|msys*|cygwin*) echo "windows" ;;
    *) echo "Unsupported OS: $os" >&2; exit 1 ;;
  esac
}

# Detect architecture
detect_arch() {
  arch=$(uname -m)
  case "$arch" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
  esac
}

# Succeed when an option value is present and is not another option.
is_option_value() {
  [ -n "$1" ] && [ "${1#-}" = "$1" ]
}

# Print a release tag in the v1.2.3 or v1.2.3-rc.1 form, adding the leading
# v when it is missing. Fail on anything else, so the tag is safe in a URL.
normalize_version() {
  tag="$1"
  case "$tag" in
    *[!0-9A-Za-z.-]*) return 1 ;;
  esac
  case "$tag" in
    v*) ;;
    *) tag="v${tag}" ;;
  esac
  printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || return 1
  echo "$tag"
}

# GET a GitHub API URL. GITHUB_TOKEN, when set, goes in a curl config read
# from stdin, so it never appears in the process list or the output.
github_api_get() {
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    printf 'header = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN" | curl -sSfL --config - "$1"
  else
    curl -sSfL "$1"
  fi
}

# Get latest release version from GitHub API
get_latest_version() {
  version=$(github_api_get "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
  if [ -z "$version" ]; then
    echo "Failed to determine latest version" >&2
    exit 1
  fi
  echo "$version"
}

# The release binary is nullify.exe on Windows and nullify elsewhere.
binary_file_name() {
  if [ "$1" = "windows" ]; then
    echo "${BINARY_NAME}.exe"
  else
    echo "${BINARY_NAME}"
  fi
}

# Print the SHA-256 of a file.
sha256_of() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Error: no sha256sum or shasum found, cannot verify binary integrity" >&2
    exit 1
  fi
}

# Print the extra cosign verify-blob flag that reads a Sigstore bundle in the
# protobuf format: none for cosign 3 and later, --new-bundle-format for cosign
# 2.6 to 2.x. Fail for an older cosign, which cannot read every bundle.
cosign_bundle_flag() {
  cosign_version=$(cosign version 2>/dev/null | awk '$1 == "GitVersion:" {print $2}' | sed 's/^v//')
  cosign_major=$(printf '%s' "$cosign_version" | cut -d. -f1)
  cosign_minor=$(printf '%s' "$cosign_version" | cut -d. -f2)
  case "$cosign_major" in
    ''|*[!0-9]*) return 1 ;;
  esac
  case "$cosign_minor" in
    ''|*[!0-9]*) return 1 ;;
  esac
  if [ "$cosign_major" -ge 3 ]; then
    echo ""
  elif [ "$cosign_major" -eq 2 ] && [ "$cosign_minor" -ge 6 ]; then
    echo "--new-bundle-format"
  else
    return 1
  fi
}

# Verify the Sigstore signature of checksums.txt when cosign is installed.
# A release is signed when its own assets include checksums.txt.sigstore.json,
# so the rule does not depend on which version first shipped a signature. A
# signature that does not verify always stops the install. A missing or old
# cosign, or a release without a signature, stops it only with
# --require-signature; otherwise the install goes on with the SHA-256 check
# alone and says so.
verify_signature() {
  checksums_path="$1"
  bundle_path="$2"
  require="$3"

  if ! command -v cosign > /dev/null 2>&1; then
    if [ "$require" = "true" ]; then
      echo "Error: --require-signature needs cosign (https://docs.sigstore.dev/cosign/system_config/installation/)" >&2
      exit 1
    fi
    echo "WARNING: cosign is missing. This install checks SHA-256 only. Install cosign and use --require-signature to verify the release signature." >&2
    return 0
  fi
  if ! bundle_flag=$(cosign_bundle_flag); then
    if [ "$require" = "true" ]; then
      echo "Error: cosign 2.6 or later is needed to check the checksums signature" >&2
      exit 1
    fi
    echo "cosign is older than 2.6: skipping the checksums signature check."
    return 0
  fi
  if [ ! -s "$bundle_path" ]; then
    if [ "$require" = "true" ]; then
      echo "Error: this release has no checksums.txt.sigstore.json signature" >&2
      exit 1
    fi
    echo "This release has no checksums signature: skipping the signature check."
    return 0
  fi

  # shellcheck disable=SC2086 # bundle_flag is empty or one flag.
  if ! cosign_output=$(cosign verify-blob $bundle_flag \
    --bundle "$bundle_path" \
    --certificate-identity "$SIGNER_IDENTITY" \
    --certificate-oidc-issuer "$SIGNER_ISSUER" \
    "$checksums_path" 2>&1); then
    echo "$cosign_output" >&2
    echo "Error: the checksums.txt signature does not verify against ${SIGNER_IDENTITY}, refusing to install" >&2
    exit 1
  fi
  echo "Checksums signature verified."
}

# Verify an archive against checksums.txt. An archive missing from
# checksums.txt is an error: installing it would skip the integrity check.
verify_checksum() {
  archive_path="$1"
  archive_file="$2"
  checksums_path="$3"

  expected_checksum=$(awk -v f="$archive_file" '$2 == f {print $1}' "$checksums_path")
  if [ -z "$expected_checksum" ]; then
    echo "Error: checksums.txt has no checksum for ${archive_file}, refusing to install an unverified binary" >&2
    exit 1
  fi

  actual_checksum=$(sha256_of "$archive_path")
  if [ "$actual_checksum" != "$expected_checksum" ]; then
    echo "Checksum verification failed!" >&2
    echo "Expected: ${expected_checksum}" >&2
    echo "Actual:   ${actual_checksum}" >&2
    exit 1
  fi
  echo "Checksum verified."
}

main() {
  # Parse arguments
  NULLIFY_HOST=""
  requested_version=""
  require_signature="false"
  base_url="${NULLIFY_CLI_DOWNLOAD_URL:-}"
  while [ $# -gt 0 ]; do
    case "$1" in
      --host)
        if [ $# -lt 2 ] || ! is_option_value "$2"; then
          usage_error "--host needs a value, for example --host acme.nullify.ai"
        fi
        NULLIFY_HOST="$2"
        shift 2
        ;;
      --host=*)
        NULLIFY_HOST="${1#*=}"
        if [ -z "$NULLIFY_HOST" ]; then
          usage_error "--host needs a value, for example --host=acme.nullify.ai"
        fi
        shift
        ;;
      --version)
        if [ $# -lt 2 ] || ! is_option_value "$2"; then
          usage_error "--version needs a release tag, for example --version v1.2.3"
        fi
        requested_version="$2"
        shift 2
        ;;
      --version=*)
        requested_version="${1#*=}"
        if [ -z "$requested_version" ]; then
          usage_error "--version needs a release tag, for example --version=v1.2.3"
        fi
        shift
        ;;
      --base-url)
        if [ $# -lt 2 ] || ! is_option_value "$2"; then
          usage_error "--base-url needs a value, for example --base-url https://files.example.com/nullify-cli"
        fi
        base_url="$2"
        shift 2
        ;;
      --base-url=*)
        base_url="${1#*=}"
        if [ -z "$base_url" ]; then
          usage_error "--base-url needs a value, for example --base-url=https://files.example.com/nullify-cli"
        fi
        shift
        ;;
      --require-signature)
        require_signature="true"
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        usage_error "unknown argument: $1"
        ;;
    esac
  done

  if [ -n "$requested_version" ]; then
    version=$(normalize_version "$requested_version") ||
      usage_error "--version must be a release tag such as v1.2.3 or v1.2.3-rc.1, not: ${requested_version}"
  fi

  if [ -n "$base_url" ]; then
    case "$base_url" in
      https://?*) ;;
      *) usage_error "the download address must start with https://, not: ${base_url}" ;;
    esac
    if [ -z "$requested_version" ]; then
      usage_error "a download address needs --version, for example --version v1.2.3"
    fi
    base_url="${base_url%/}"
  else
    base_url="https://github.com/${REPO}/releases/download"
  fi

  os=$(detect_os)
  arch=$(detect_arch)
  if [ -z "$requested_version" ]; then
    version=$(get_latest_version)
  fi

  echo "Installing Nullify CLI ${version} for ${os}/${arch}..."

  # Determine archive extension
  if [ "$os" = "windows" ]; then
    ext="zip"
    if ! command -v unzip > /dev/null 2>&1; then
      echo "Error: unzip is required to extract the Windows release" >&2
      exit 1
    fi
  else
    ext="tar.gz"
  fi
  binary_file=$(binary_file_name "$os")

  archive_name="nullify_${os}_${arch}.${ext}"
  download_url="${base_url}/${version}/${archive_name}"
  checksums_url="${base_url}/${version}/checksums.txt"
  bundle_url="${checksums_url}.sigstore.json"

  # Create temp directory
  tmp_dir=$(mktemp -d)
  trap 'rm -rf "$tmp_dir"' EXIT

  # Download archive and checksums
  echo "Downloading ${download_url}..."
  if ! curl -sSfL -o "${tmp_dir}/${archive_name}" "$download_url"; then
    echo "Error: could not download ${archive_name} for ${version}." >&2
    echo "Check that the release has this file: ${download_url}" >&2
    exit 1
  fi
  curl -sSfL -o "${tmp_dir}/checksums.txt" "$checksums_url"
  # Fetch the signature only when it will be checked. Only a 404 means the
  # release has no signature. Any other failure stops the install, so a
  # network error is never read as "unsigned".
  bundle_status=404
  if [ "$require_signature" = "true" ] || { command -v cosign > /dev/null 2>&1 && cosign_bundle_flag > /dev/null; }; then
    bundle_status=$(curl -sSL -o "${tmp_dir}/checksums.txt.sigstore.json" -w '%{http_code}' "$bundle_url") || bundle_status="error"
  fi
  case "$bundle_status" in
    200)
      if [ ! -s "${tmp_dir}/checksums.txt.sigstore.json" ]; then
        echo "Error: the release's checksums.txt.sigstore.json is empty, refusing to install" >&2
        exit 1
      fi
      ;;
    404) rm -f "${tmp_dir}/checksums.txt.sigstore.json" ;;
    *)
      echo "Error: could not download checksums.txt.sigstore.json (${bundle_status})" >&2
      exit 1
      ;;
  esac

  echo "Verifying checksums signature..."
  verify_signature "${tmp_dir}/checksums.txt" "${tmp_dir}/checksums.txt.sigstore.json" "$require_signature"

  # Verify checksum
  echo "Verifying checksum..."
  verify_checksum "${tmp_dir}/${archive_name}" "$archive_name" "${tmp_dir}/checksums.txt"

  # Extract
  echo "Extracting..."
  if [ "$ext" = "zip" ]; then
    unzip -q "${tmp_dir}/${archive_name}" -d "${tmp_dir}/extracted"
  else
    mkdir -p "${tmp_dir}/extracted"
    tar -xzf "${tmp_dir}/${archive_name}" -C "${tmp_dir}/extracted"
  fi

  if [ ! -f "${tmp_dir}/extracted/${binary_file}" ]; then
    echo "Error: ${archive_name} does not contain ${binary_file}" >&2
    exit 1
  fi

  # Determine install directory
  if [ -w "/usr/local/bin" ]; then
    install_dir="/usr/local/bin"
  elif [ -d "${HOME}/.local/bin" ]; then
    install_dir="${HOME}/.local/bin"
  else
    mkdir -p "${HOME}/.local/bin"
    install_dir="${HOME}/.local/bin"
  fi

  # Install binary
  cp "${tmp_dir}/extracted/${binary_file}" "${install_dir}/${binary_file}"
  chmod +x "${install_dir}/${binary_file}"

  echo ""
  echo "Nullify CLI ${version} installed to ${install_dir}/${binary_file}"

  # Check if install dir is in PATH
  case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *)
      echo ""
      echo "NOTE: ${install_dir} is not in your PATH."
      echo "Add it by running:"
      echo "  export PATH=\"${install_dir}:\$PATH\""
      ;;
  esac

  # Configure host if provided
  if [ -n "$NULLIFY_HOST" ]; then
    NULLIFY_DISABLE_AUTOUPDATE=1 "${install_dir}/${binary_file}" auth switch --host "$NULLIFY_HOST"
    echo "Configured host: ${NULLIFY_HOST}"
  fi

  echo ""
  echo "Run 'nullify --version' to verify the installation."

  if [ -n "$NULLIFY_HOST" ]; then
    echo "Run 'nullify auth login' to authenticate."
  else
    echo "Run 'nullify auth login' to sign in through nullify.ai, or 'nullify auth login --host <your-instance>.nullify.ai' for your own instance."
  fi
  echo "To install self-hosted Nullify on your Kubernetes cluster, run 'nullify selfhosted setup --license nullify-license.json' (guide: https://docs.nullify.ai/self-hosted)."
}

main "$@"
