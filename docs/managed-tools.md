# Managed tool versions

Use this feature on enrolled devices when the organisation wants to approve
specific versions of developer tools. The machine settings pin the catalogue
and its signing key. The enrolled helper obtains current tool policy from the
tenant gateway. A repository can select an approved version.

## Set up a device

1. Enrol the system helper and configure the [managed package gateway](managed-settings.md#managed-package-downloads).
   Install the CLI and helper in protected machine locations. Set a minimum
   CLI version that recognises these settings before enabling the policy.
2. Create a dedicated, empty tool directory on a local volume with hard link
   support. Protect the entire path. On Unix, root must own each component
   and standard users and groups must have no write access. On Windows,
   use a local path owned by Administrators or SYSTEM with no standard-user
   write grants. Avoid symbolic links and reparse points.
3. Publish the signed catalogue described below. Allow HTTPS access to its
   origin and the tenant gateway. Block direct public registry and artifact
   downloads. Restrict alternate executables, shells, container engines and
   unmanaged build agents with endpoint controls.
4. Deploy the following settings through device management. Replace the
   examples with the device's gateway, catalogue URL, public key and directory.
   Keep all required gateway settings in the same policy file.

```json
{
  "permissions": {"disableBypassPermissionsMode": "disable"},
  "requiredGuardrails": {
    "packageGateway": "your-tenant.pkg.example",
    "packagePolicy": true,
    "packagePolicyUnavailable": "deny",
    "managedTools": true,
    "toolCatalog": "https://tools.example.org/v1/catalog.json",
    "toolCatalogKey": "<base64 of the 32-byte Ed25519 public key>",
    "toolDirectory": "/opt/nullify/tools"
  }
}
```

5. Configure tool policy in the tenant. For example, approve `uv` versions
   `0.9.1` and `0.9.2` and select `0.9.1` by default. Run the following
   commands as an administrator in a trusted directory without project pins.
   Sync installs the policy defaults. Create launchers in a **new** directory
   under an existing protected parent.

```sh
nullify tools list
nullify tools sync
nullify tools install uv@0.9.2
nullify tools doctor
nullify packages shims /opt/nullify/launchers
```

6. Put the launcher directory first on the managed system PATH. As a standard
   user, verify `nullify tools run -- uv --version` and `uv --version` agree.
   Confirm a disallowed pin fails before the tool starts. Regenerate launchers
   in a new protected directory and update PATH after changing the names of
   approved tools or replacing the CLI. Keep the CLI's own location outside
   the launcher directory.

## Choose a policy mode

| Mode | Executable selection |
| --- | --- |
| Existing | Use the administrator's `packageManagerPaths`. No catalogue is required. Project pins do not apply. |
| Managed | Listed tools require an approved version and digest. Unlisted tools can use `packageManagerPaths`. A project cannot pin an unlisted tool. |
| Locked | Use only listed, approved versions. A machine path can satisfy a pin only when its bytes match the signed entry. Child commands inherit a PATH restricted to the verified launcher directory. |

With `managedTools` absent or false, existing package manager paths and
launchers retain their previous behaviour. The four optional settings in the
example are only for the managed tool feature. Supply the catalogue URL, key
and tool directory together when using catalogue versions.

The helper must return live policy on every managed launch. A policy rule
accepts exact three-part versions or a major line such as `1.x`. Default
versions and project pins must be exact. Published revocations of SHA-256
digests also apply to previously installed binaries and existing machine
paths. The CLI refuses an invalid or missing policy, unapproved version,
failed signature, stale catalogue, revoked digest or modified executable.
There is no PATH fallback. Revocation blocks subsequent launches through the
CLI. Remove retired files with device management and restrict direct execution
outside the launchers. Running processes need separate handling.

Downloads use the proxy of the environment (`HTTPS_PROXY`, `NO_PROXY`) and the
certificate authorities of the CLI, with `caBundle` of the managed settings.

Automatic install can fetch a missing approved version when the caller has
write access to the protected tool directory. The CLI never elevates. Preload
all required versions through administrator-run `tools install` or
`tools sync` on standard-user machines. Explicit installation adds a version
alongside existing versions. It leaves project pins and defaults unchanged.
Use `nullify tools install node@22` to install the highest approved 22.x
version in the current catalogue for this platform. Use the exact version
it prints for a reproducible project pin.

## Select versions in a project

Commit a regular file named `.nullify-tools.json` in the repository root.

```json
{"uv": "0.9.2"}
```

The CLI uses the file in the current directory first, then the nearest Git
root. One file supplies all pins. Unspecified tools use tenant defaults.
The file accepts a JSON object up to 64 KiB with unique names and exact
versions. URLs, paths and signing keys cannot supply artifacts.

```sh
nullify tools list
nullify tools doctor
nullify tools run -- uv --version
```

Type `/toolchains` in chat to see the active policy revision and selected
versions. In locked mode, use one approved tool with plain arguments per
shell command. The CLI refuses shell operators, substitutions and pipelines.

List shows approved platform versions, their installation paths and which
ones are selected. Doctor verifies the selection without installing anything
and exits with an error if selected versions are missing. Sync installs
missing selections. The CLI verifies each file independently. If a download
fails, completed installations stay available.

## Publish the catalogue

Use a dedicated signing key controlled by the release process. Distribute its
public key through device management. Keep the private key outside the
catalogue server, repositories and managed devices. Review the provenance and
native dependencies of each executable before signing it.

Serve the envelope and binaries from a single HTTPS origin. The CLI rejects
redirects, embedded credentials, query parameters, fragments and HTTP content
encoding. Configure direct connectivity and machine certificate trust. The
endpoint does not receive the device's gateway credentials. The response
envelope is at most 4 MiB. Use a short publication interval and an accurate
device clock.

The payload is a UTF-8 JSON document. Set the validity interval to at most
24 hours and bind it to the exact tenant gateway hostname. Each combination
of name, version, OS and architecture occurs once. Use Go platform names such
as `linux/amd64`, `darwin/arm64` and `windows/amd64`. Replace the example
times, digest and size before signing.

```json
{
  "schemaVersion": 1,
  "gateway": "your-tenant.pkg.example",
  "issuedAt": "2026-12-16T00:00:00Z",
  "expiresAt": "2026-12-17T00:00:00Z",
  "artifacts": [
    {
      "name": "uv",
      "version": "0.9.1",
      "os": "linux",
      "arch": "amd64",
      "url": "https://tools.example.org/v1/uv-linux-amd64-0.9.1",
      "sha256": "<64 lowercase hexadecimal characters>",
      "size": 12345678
    }
  ]
}
```

Add a second artifact for `0.9.2` to support the project example. The
`size` is the byte count of the complete, uncompressed executable, up to
512 MiB. The CLI checks the platform file header, exact size and SHA-256.
Provide a single native executable per entry. Archives, package installers
and script entry points are unsupported. For tools with runtime trees, use a
reviewed native launcher with separately protected runtime files or retain
existing machine pins in an appropriate policy mode. The catalogue digest
covers only the listed executable.

Sign the exact payload bytes with Ed25519. Publish a JSON envelope whose
`payload` and `signature` are standard padded base64 strings. A signing job
using OpenSSL 3 and an existing Ed25519 private key can generate it with the
following commands.

```sh
openssl pkeyutl -sign -rawin -inkey release-key.pem -in payload.json -out signature.bin
python3 - <<'PY'
import base64, json, pathlib
def encoded(path):
    return base64.b64encode(pathlib.Path(path).read_bytes()).decode("ascii")
envelope = {"payload": encoded("payload.json"), "signature": encoded("signature.bin")}
pathlib.Path("catalog.json").write_text(json.dumps(envelope), encoding="utf-8")
PY
```

Deploy the raw 32-byte public key in standard base64. An entire PEM file or
DER public key includes extra data and will fail validation. Rotate the key
and the catalogue URL together through machine policy. Keep a dedicated origin
for old clients until they receive the new policy. Revoke compromised digests
through tenant policy immediately, including those still in unexpired catalogues.

## Tool coverage and boundaries

On a device with managed tools, `nullify packages aliases` also prints shell
aliases for managed tools. Add `--powershell` for PowerShell. Aliases are
optional. Protected launchers and endpoint restrictions remain necessary.

- The [25 package managers](../packaging/package-firewall/README.md) retain
  command preflight and gateway checks. The managed `node` and `python`
  launchers use the npm and PyPI gateway checks respectively. Use
  `python -m pip install` with pinned requirements for package preflight.
- `mvn`, `gradle`, `dotnet`, `nuget`, `composer`, `docker`, `apt`,
  `apt-get`, `apk`, `yum`, `dnf`, `brew`, `choco`, `winget`, `terraform`,
  `helm` and `code` have executable controls. Their own downloads require
  separate repository, proxy and network controls. Docker also requires
  explicit permission in tool policy.

Locked PATH excludes ordinary system utilities. Test build scripts and
approved runtime dependencies before rollout. Scripts, child processes and
applications can change their environment, invoke absolute paths or use
other network clients. Use OS application controls, repository controls
and outbound allowlists to enforce these boundaries.
