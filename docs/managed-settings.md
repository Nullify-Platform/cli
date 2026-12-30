# Managed settings for the Nullify CLI

An organisation enforces the Nullify CLI, the Developer firewall and the editor integrations on the devices it
manages with a managed settings file. The model is the same as Claude Code's managed settings: an administrator
deploys the file with MDM or configuration management. Users can override recommendations in `defaults`.

## 1. Where the CLI reads managed settings

| Platform | File | Fragments |
|---|---|---|
| macOS | `/Library/Application Support/Nullify/managed-settings.json` | `/Library/Application Support/Nullify/managed-settings.d/*.json` |
| macOS (MDM) | Managed preferences domain `ai.nullify.cli`, as MDM delivers it: `/Library/Managed Preferences/ai.nullify.cli.plist` (computer) and `/Library/Managed Preferences/<user>/ai.nullify.cli.plist` (user). The CLI never reads `~/Library/Preferences`. | — |
| Linux and WSL | `/etc/nullify/managed-settings.json` | `/etc/nullify/managed-settings.d/*.json` |
| Windows | `<Program Files>\Nullify\managed-settings.json` (normally `C:\Program Files\Nullify\managed-settings.json`). The CLI asks Windows for the Program Files folder and ignores `%ProgramFiles%`, which a user can change. | `<Program Files>\Nullify\managed-settings.d\*.json` |

Rules:

- The files must be owned by root (Administrators on Windows) and not writable by group or others. The CLI refuses
  a managed file that a standard user can write and reports it in `nullify doctor --managed` (a user who can write
  the file can switch the policy off). On Windows, an access list entry that applies only to child items
  (inherit-only), or that names CREATOR OWNER or CREATOR GROUP, does not count as write access.
- The CLI reads the base file, then each fragment in `managed-settings.d/` in lexical order of file name (hidden
  files and files without `.json` are skipped), then (on macOS) the MDM managed preferences: the user-level plist,
  then the computer-level plist. A later source wins for a single value, so the computer-level profile wins over
  the user-level one, and both win over the files. Lists (permission rules, hooks, required integrations, required git hooks) are joined and
  duplicates are removed. Objects merge key by key.
- The plist uses the same key names and structure as the JSON file (a dictionary at the top level, nested
  dictionaries and arrays below). A `.mobileconfig` payload of type `ai.nullify.cli` carries it.
- A managed file that does not parse is an error, not an empty policy. The CLI stops with "Your organisation's
  managed settings at <path> are not valid: <reason>. Ask your IT team." Only `nullify version`, `nullify doctor`
  and `nullify update` still run.
- There is no environment variable or flag that changes these paths.

## 2. Precedence

Enforced values win over user choices. Recommendations in `defaults` fill gaps.
The CLI never writes them into personal configuration. Remove an enforcement
key and restart to use the previous personal preference again.

When a policy supplies the host or enforces the organization, signing in
stores credentials for that destination and keeps the corresponding personal
preference. Run `nullify auth switch` without flags to list configured hosts.
Use `nullify org use` to change the organization where policy permits it.

```json
{
  "host": "acme.nullify.ai",
  "defaults": {"org": "acme", "backend": "websocket", "permissionMode": "plan"},
  "allowedSessionServers": ["local", "build-server"]
}
```

- `defaults.host` follows the flag, environment and host in `~/.nullify/config.json`.
- `defaults.org` follows explicit, environment, repository and stored choices.
  Access is still checked against the signed-in user's organizations.
- `defaults.backend` follows the backend saved with `/backend`.
- `defaults.permissionMode` accepts `default` or `plan`. It follows the mode flag
  and private project and user settings under `~/.nullify`.
- Enforce with `host`, `org`, `backend` and `permissions.defaultMode` respectively.
  Managed rules, guardrails and hooks also apply when you use recommendations.
  Review unknown keys in `nullify doctor --managed -o json` on a pilot machine.

## 3. Keys

```json
{
  "host": "acme.nullify.ai",
  "org": "acme",
  "minimumVersion": "0.34.0",
  "caBundle": "/etc/ssl/corp-ca.pem",
  "permissions": {
    "allow": ["Bash(npm test)"],
    "ask": ["Bash(git push:*)"],
    "deny": ["Read(./.env)", "Read(~/.aws/**)"],
    "defaultMode": "default",
    "disableBypassPermissionsMode": "disable"
  },
  "allowManagedPermissionRulesOnly": true,
  "hooks": {
    "PreToolUse": [
      { "matcher": "shell", "hooks": [{ "type": "command", "command": "/usr/local/bin/acme-policy-check", "timeout": 30 }] }
    ]
  },
  "allowManagedHooksOnly": true,
  "requiredGuardrails": {
    "packagePolicy": true,
    "packagePolicyUnavailable": "warn",
    "secretsWithholding": true,
    "gitHooks": ["pre-commit", "pre-push"]
  },
  "requiredIntegrations": ["claude-code", "codex", "cursor", "vscode"]
}
```

| Key | Type | Effect |
|---|---|---|
| `backend`, `defaults.backend` | `websocket`, `claude-code`, `codex` | Select the interactive backend. Required package policy forces hosted chat. Only personal configuration can specify an adapter. |
| `allowedSessionServers` | Array of SSH destinations or `local` | On a managed device native sessions require a literal match. Lists combine across policy sources. A managed SSH server also needs `local`. Protect the SSH configuration separately. |
| `host` | string | The only Nullify host the CLI uses. `--host`, `NULLIFY_HOST` and `auth login --host` with another host are refused. |
| `org` | string | The only organisation (name or id). `--org` and `nullify org use` with another organisation are refused. |
| `minimumVersion` | semver string | Below this version the CLI refuses to run any command except `version`, `update` and `doctor`, and says to run `nullify update`. |
| `caBundle` | string | Absolute path of a PEM file of extra certificate authorities that the CLI trusts next to the system ones, for a self-hosted installation or a proxy with a private certificate authority. `--ca-bundle` and `NULLIFY_CA_BUNDLE` come first, and the file that a person saved at sign-in comes last. |
| `permissions.allow` / `ask` / `deny` | rule strings | Same syntax as user settings (`Bash(...)`, `Read(...)`, `Edit(...)`). Managed `deny` and `ask` rules always apply first. |
| `permissions.defaultMode` | `default` or `plan` | The mode at start. `acceptEdits` is refused here when `disableBypassPermissionsMode` is set. |
| `permissions.disableBypassPermissionsMode` | `"disable"` | Turns off every mode that skips approval: today `acceptEdits` (Shift+Tab skips it, `--permission-mode acceptEdits` is refused), and any such mode added later. |
| `allowManagedPermissionRulesOnly` | bool | User, project and local `allow`/`ask`/`deny` rules are ignored. Only managed rules and the built-in defaults apply. "Always allow" in an approval panel then approves only once. |
| `hooks` | object | Same shape as the `hooks` key of user settings (PreToolUse, PostToolUse, UserPromptSubmit, Stop). Managed hooks run first and need no per-hook approval. |
| `allowManagedHooksOnly` | bool | User, project and local hooks do not run. |
| `requiredGuardrails.packageGateway` | DNS name | [Require the machine enrollment](#managed-package-downloads) and an enforcing gateway. |
| `requiredGuardrails.packageManagerPaths` | object | Map each [managed launcher](../packaging/package-firewall/README.md) to its absolute, machine-owned executable path. Required for gateway launches that use existing machine paths. |
| `requiredGuardrails.managedTools` | boolean | Enforce live [managed tool policy](managed-tools.md) for CLI launches. Requires `packageGateway`. Off by default. |
| `requiredGuardrails.toolCatalog` | string | HTTPS URL of the signed catalogue. Required for listed managed versions. |
| `requiredGuardrails.toolCatalogKey` | string | Standard base64 of the raw 32-byte Ed25519 public key. |
| `requiredGuardrails.toolDirectory` | string | Protected local directory for digest-verified executables. |
| `requiredGuardrails.packagePolicy` | bool | The package policy check before an install command or a dependency edit cannot be turned off. |
| `requiredGuardrails.packagePolicyUnavailable` | `"warn"` (default), `"ask"` or `"deny"` | What happens when the policy cannot be checked (Nullify unreachable, a server error, no sign-in, a version that cannot be resolved). `warn`: agent hooks allow the command with a visible warning, and Nullify chat asks the user. `ask`: the hook or chat asks for approval. Codex refuses calls that require approval. `deny`: calls that cannot be decoded or checked are refused. A policy verdict of `block` or `hide` always denies. Decoded calls with no detected install or dependency change proceed without a package check. |
| `requiredGuardrails.secretsWithholding` | bool | Withholding of secrets from local tool output and editor context cannot be turned off. |
| `requiredGuardrails.gitHooks` | list of `pre-commit`, `pre-push` | In a git repository, the CLI installs the Nullify git hooks when they are missing (it says so), and `doctor --managed` reports a repository without them. A foreign hook is chained, never replaced. |
| `requiredIntegrations` | list of `claude-code`, `codex`, `cursor`, `vscode`, `windsurf`, `jetbrains` | `doctor --managed` checks that each is configured on the device (section 5). |

Unknown keys are reported by `doctor --managed` as warnings and otherwise ignored, so a newer policy works with an
older CLI.

## 4. `nullify doctor --managed`

Prints a compliance report and exits 0 when the device complies, 1 on drift, 2 when the managed settings are
missing or do not parse. `-o json` gives the same report as JSON. Checks:

- CLI version against `minimumVersion`.
- Managed settings present, owned by root/Administrators, not user-writable, and parse. Which files and fragments
  were read.
- With `packageGateway`, doctor checks that every name in `packageManagerPaths` resolves on PATH to
  a protected launcher for this CLI and has a separate, trusted native executable. It checks for conflicting
  source settings in the environment and current project. It runs the system helper's `gate` check once per
  configured ecosystem using the exact gateway host. A failed check exits 1. If no launchers are configured,
  doctor reports a warning and probes npm only. The gateway checks use the machine enrollment.
- Without `packageGateway`, the package policy check reads npm, pnpm, yarn, pip, uv and conda configuration
  from user and global files and environment variables such as `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`,
  `UV_INDEX_URL`, `UV_DEFAULT_INDEX`, `npm_config_registry`, `NPM_CONFIG_REGISTRY`, `YARN_NPM_REGISTRY_SERVER`
  and `CONDA_CHANNELS`. It reports a user file that shadows a system file and reads `nullify-pkg status`
  when the helper is on PATH.
- Required git hooks present in the current repository.
- Required integrations (drift when missing): Claude Code managed settings (`managed-settings.json` or a
  `managed-settings.d/` fragment) hold the `nullify git check-hook --hook claude-code`, `nullify packages check --hook claude-code` and `nullify secrets scan-file
  --hook claude-code` hooks (absolute path allowed); the Codex `requirements.toml` holds the `--hook codex` hooks;
  Cursor's enterprise `hooks.json` (`/Library/Application Support/Cursor/hooks.json`, `/etc/cursor/hooks.json`,
  `C:\ProgramData\Cursor\hooks.json`) holds the `--hook cursor` hooks; the VS Code extension `nullify.nullify-vscode`
  is installed. Reported as information only, never drift: Claude Code `managed-mcp.json`, a Codex MCP allowlist
  entry, Cursor `~/.cursor/permissions.json`, and on Windows the Codex `managed_config.toml` (it is in the user
  profile, so it is not treated as managed).

`--report` also sends the result to the organisation in Nullify with `POST /pkgfirewall/devices/checks`, signed in
as the user (an API token is refused). The report is keyed on a stable device id that the CLI keeps in its state
folder. It holds the managed sources, the four integration states and the drift findings, with control and
text-direction characters removed. The device helper token from `device.json` is sent only to link the report to a
firewall device; when Nullify refuses the link, the report is sent again without it. The report is sent only when
it changed or a day has passed. When Nullify answers 404 (the Developer firewall is off, or the server does not have
the route yet), the CLI says so in one line and exits with the doctor result. Any other failure to send exits 3 on
a compliant device.

## 5. `nullify integrate <target> --managed --print`

`nullify integrate <target>|all --managed --print [--os macos|linux|windows] [--cli-path <abs path>] [--mcp-url <https url>] [--restrict-mcp]`
prints the payloads an administrator deploys with MDM for one operating system (`--os`, default the one that runs
the CLI), with the target path or MDM key of each. It never writes a system path. `all` prints every target. The
keys below were checked against each vendor's documentation on 2026-12-10 (sources in section 6) and match the
managed-devices kit in the public docs (`shared/` for macOS and Linux, `Remediate-NullifyCompliance.ps1` for
Windows); the tests compare the printed payloads with those files.

- Every hook and MCP command uses the absolute path of the CLI: `--cli-path <path>` when given, otherwise the
  standard install path of the kit (`/opt/nullify/bin/nullify` on macOS and Linux,
  `C:\Program Files\Nullify\bin\nullify.exe` on Windows). The CLI says which path it used and refuses a path that
  is not absolute on the chosen operating system.
- Hook commands quote the path for the program that runs them. macOS and Linux: a POSIX shell word (single quotes
  when the path has a space). Claude Code on Windows: the exec form, `"command": "<path>"` with `"args": [...]`, so
  no shell parses the path. Cursor on Windows runs hooks in PowerShell: `& '<path>' ...`. Codex on Windows does not
  document the shell that runs hooks: the CLI prints the kit's form `"<path>" ...` with a note to test it on one
  machine first (Codex documents `command_windows`, a Windows-only override, but not its shell).
- MCP server: the CLI prints two variants: A names the hosted Nullify MCP server (`--mcp-url`, default
  `https://api.nullify.ai/mcp`), B the local server, `<path> mcp serve`. It probes the hosted URL and says which
  variant to deploy. For a self-hosted installation, which has no hosted server, it sends no probe and prints only
  the local variant. The probe is an unauthenticated MCP `initialize` POST to the URL: a 401 whose
  `WWW-Authenticate` header carries `resource_metadata` means the hosted server is on; any other answer (today a 404,
  because the server is off) means the local server, with a warning that names the answer. `nullify integrate`
  (unmanaged), `nullify init` and `nullify doctor --managed` use the same probe; in `doctor --managed` the local
  fallback is compliant with a notice, not drift.
- No payload restricts other MCP servers unless the admin passes `--restrict-mcp`, and each allowlist is printed
  with a warning that it blocks every server it does not list.
- `nullify integrate claude-code` (managed or not) runs `claude --version` when `claude` is on PATH and says when it is
  older than 2.1.295, or that the version could not be checked. It never fails the command.

The Developer firewall includes a Git check in the managed Claude Code,
Codex and Cursor settings. Deploy the new settings to existing devices
and run `nullify doctor --managed` to detect missing hooks. These hooks
check recognized commit and push commands before a shell runs them.
Use `nullify git push`, an active Git launcher, or the executable Nullify
pre-push hook in the target repository to check the outgoing commits.
If workspace access fails, run `nullify auth login` and confirm your
organization and firewall subscription with an administrator.

Shell command package detection is advisory. It checks the package operations it can identify from the command text.
Enforce package source restrictions at the registry or network layer for commands that install through scripts or
other indirect inputs.

### Claude Code (`claude-code`)

A fragment for `managed-settings.d/50-nullify.json` next to `managed-settings.json`
(`/Library/Application Support/ClaudeCode/`, `/etc/claude-code/`, `C:\Program Files\ClaudeCode\`), or the same keys
in the macOS managed preferences domain `com.anthropic.claudecode`. `onFailure: "block"` needs Claude Code 2.1.295
or later; with it, Claude Code blocks every shell command while the CLI is missing or broken. The package hook runs
on every shell command and every file write or edit (`Write`, `Edit` and `MultiEdit`, which it checks when the file is
a manifest), and returns at once for a command that is not an install and a file that is not a manifest. On Windows
each hook uses the exec form. The `Stop` hook checks the uncommitted changes when Claude finishes.

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash|PowerShell|Write|Edit|MultiEdit", "hooks": [{ "type": "command", "command": "/opt/nullify/bin/nullify packages check --hook claude-code", "timeout": 30, "onFailure": "block" }] },
      { "matcher": "Bash|PowerShell", "hooks": [{ "type": "command", "command": "/opt/nullify/bin/nullify git check-hook --hook claude-code", "timeout": 30, "onFailure": "block" }] }
    ],
    "PostToolUse": [
      { "matcher": "Edit|MultiEdit|Write|NotebookEdit", "hooks": [{ "type": "command", "command": "/opt/nullify/bin/nullify secrets scan-file --hook claude-code", "timeout": 30 }] }
    ],
    "Stop": [
      { "hooks": [{ "type": "command", "command": "/opt/nullify/bin/nullify hooks stop --hook claude-code", "timeout": 30 }] }
    ]
  }
}
```

With `--mcp-url`, the fragment also has `"managedMcpServers": { "nullify": { "type": "http", "url": "<url>" } }`
(Claude Code 2.1.259 or later; earlier versions ignore it), which gives every user the hosted server and keeps their
own servers. Each user signs in in the browser the first time Claude Code connects. The local `managed-mcp.json`
below is then printed only as the fallback note.

With `--restrict-mcp`, the fragment also has `"allowedMcpServers": [{ "serverCommand": ["<path>", "mcp", "serve"] }]`,
or `[{ "serverUrl": "<url>" }]` with `--mcp-url`, and the CLI warns that this blocks every other MCP server that is
not in the list.

Without `--mcp-url`, `managed-mcp.json` (same folders, optional) is printed with a warning that it takes exclusive
control of MCP in Claude Code:

```json
{ "mcpServers": { "nullify": { "type": "stdio", "command": "/opt/nullify/bin/nullify", "args": ["mcp", "serve"] } } }
```

### Codex (`codex`)

`requirements.toml` at `/etc/codex/requirements.toml` (Linux and macOS) or `%ProgramData%\OpenAI\Codex\requirements.toml`
(Windows), or base64 in the macOS domain `com.openai.codex` key `requirements_toml_base64`:

```toml
[features]
hooks = true

[hooks]
managed_dir = "/opt/nullify/bin"

[[hooks.PreToolUse]]
matcher = "^(Bash|apply_patch)$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/opt/nullify/bin/nullify packages check --hook codex"
timeout = 30

[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/opt/nullify/bin/nullify git check-hook --hook codex"
timeout = 30

[[hooks.PostToolUse]]
matcher = "^apply_patch$"

[[hooks.PostToolUse.hooks]]
type = "command"
command = "/opt/nullify/bin/nullify secrets scan-file --hook codex"
timeout = 30

[[hooks.Stop]]

[[hooks.Stop.hooks]]
type = "command"
command = "/opt/nullify/bin/nullify hooks stop --hook codex"
timeout = 30
```

On Windows the folder key is `windows_managed_dir` and each command is `'"C:\Program Files\Nullify\bin\nullify.exe" ...'`,
printed with the note to test it on one machine first. With `--restrict-mcp`, it adds the MCP allowlist entry
`[mcp_servers.nullify.identity]` with
`command = { executable = "<path>", args = [ { match = "exact", value = "mcp" }, { match = "exact", value = "serve" } ] }`,
or `[mcp_servers.nullify]` `identity = { url = "<url>" }` with `--mcp-url`, and warns that Codex then turns off every
MCP server that no entry matches.

The managed defaults (`/etc/codex/managed_config.toml`, or `com.openai.codex` key `config_toml_base64`; on Windows
`%USERPROFILE%\.codex\managed_config.toml`, which the user can change, so the CLI says it is a default, not a
requirement) add the server: `[mcp_servers.nullify]` with `command = "<path>"` and `args = ["mcp", "serve"]`, or with
`url = "<url>"` when `--mcp-url` is given. Each user then signs in once with `codex mcp login nullify`, and the local
server is printed as the fallback.

### Cursor (`cursor`)

Enterprise `hooks.json` at `/Library/Application Support/Cursor/hooks.json`, `/etc/cursor/hooks.json` or
`C:\ProgramData\Cursor\hooks.json` (on Windows each command is `& '<path>' ...`):

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      { "command": "/opt/nullify/bin/nullify packages check --hook cursor", "timeout": 30,
        "matcher": "\\b(brew|bun|bundle|bundler|bunx|cargo|conda|corepack|deno|gem|go|mamba|micromamba|npm|npx|pdm|pip|pip3|pipenv|pipx|pixi|pnpm|pnpx|poetry|python|python3|ruby|uv|uvx|volta|yarn)\\b", "failClosed": true },
      { "command": "/opt/nullify/bin/nullify git check-hook --hook cursor", "timeout": 30,
        "matcher": "\\bgit\\b", "failClosed": true }
    ],
    "afterFileEdit": [
      { "command": "/opt/nullify/bin/nullify secrets scan-file --hook cursor", "timeout": 30 }
    ],
    "stop": [
      { "command": "/opt/nullify/bin/nullify hooks stop --hook cursor", "timeout": 30 }
    ]
  }
}
```

Optional `~/.cursor/permissions.json` (per user) that lets the read-only Nullify MCP tools run without a prompt. It
lists each read-only tool of the local `default` tool set as `nullify:<tool>`, derived from the MCP tool definitions,
never `nullify:*` (which would include write tools). The same names are served by the hosted server. The CLI warns
that `mcpAllowlist` replaces the user's in-app allowlist. Each user adds the server itself with
`nullify integrate cursor --scope user`. With `--restrict-mcp`, the CLI says to add a command entry (or a URL entry
with `--mcp-url`) to the MCP allowlist in the Cursor dashboard (Team Settings > MCP Configuration), with its warning.

### GitHub Copilot CLI (`copilot`)

A policy file, `policy.d/nullify.json`, in `/etc/github-copilot/` (macOS and Linux) or `C:\ProgramData\GitHub\Copilot\`
(Windows). On macOS and Linux root must own the file, and only root may write to it. Copilot blocks each tool call
that the hook matches while the CLI is missing or broken; a hook that takes too long does not block. Copilot in the
cloud does not read the file. Each user adds the MCP server with `nullify integrate copilot --scope user`.

### Gemini CLI (`gemini`)

System settings with the hooks and the MCP server: `/Library/Application Support/GeminiCli/settings.json`,
`/etc/gemini-cli/settings.json` or `C:\ProgramData\gemini-cli\settings.json`. Merge the keys into a file that you
already deploy. Gemini CLI runs the tool call when the hook cannot start.

### VS Code (`vscode`)

Policy `AllowedExtensions` (setting `extensions.allowed`). The CLI prints the value to merge into the organisation's
existing allow list, `{"nullify.nullify-vscode": true}`, and the form for the chosen platform: Linux
`/etc/vscode/policy.json` (`{"AllowedExtensions": {"nullify.nullify-vscode": true}}`), Windows registry
`HKLM\Software\Policies\Microsoft\VSCode` value `AllowedExtensions` (REG_SZ JSON), macOS configuration profile
payload type `com.microsoft.VSCode` key `AllowedExtensions` (string JSON). An `AllowedExtensions` value replaces the
user's setting, so the printed value is only the Nullify entry and the CLI says to merge it.

## 6. Sources for third-party keys (checked 2026-12-10)

- Claude Code: https://code.claude.com/docs/en/managed-settings.md, https://code.claude.com/docs/en/managed-mcp.md
  (`managedMcpServers`, 2.1.259; `allowedMcpServers` `serverCommand`/`serverUrl`; `managed-mcp.json` exclusive
  control), https://code.claude.com/docs/en/permissions.md, https://code.claude.com/docs/en/hooks (`onFailure`,
  2.1.295; exec form `args` with no shell; `PowerShell` tool name; `systemMessage`).
- Codex: https://learn.chatgpt.com/docs/enterprise/managed-configuration (requirements `identity` command and url
  forms, `config_toml_base64`), https://learn.chatgpt.com/docs/hooks (`[features] hooks`, `[[hooks.PreToolUse]]`,
  `managed_dir`, `windows_managed_dir`, `command_windows`, PostToolUse exit 2 and `systemMessage`),
  https://learn.chatgpt.com/docs/extend/mcp (remote server `url`, `codex mcp login`).
- Cursor (served from docs.grok.com after a redirect): https://cursor.com/docs/agent/hooks (enterprise `hooks.json`
  paths, `beforeShellExecution` `matcher` and `failClosed`, `afterFileEdit` input `file_path` and `edits`, PowerShell
  on Windows, exit 2), https://cursor.com/docs/reference/permissions (`~/.cursor/permissions.json` `mcpAllowlist`,
  `server:tool` entries), https://cursor.com/docs/context/mcp (remote entry `url`; dashboard MCP allowlist).
- VS Code: https://code.visualstudio.com/docs/enterprise/policies, https://code.visualstudio.com/docs/enterprise/extensions.
  The macOS payload type `com.microsoft.VSCode` comes from the sample profile shipped in VS Code 1.145
  (`Contents/Resources/app/policies`), as the managed-devices kit checked.

## Managed package downloads

Install the signed machine helper with `nullify-pkg gate`, enroll the machine and
set its package managers to use the tenant gateway. Require an approved CLI version
and restrict unapproved binaries through device management. Deploy the following
machine settings with the exact tenant host.

```json
{
  "permissions": { "disableBypassPermissionsMode": "disable" },
  "requiredGuardrails": {
    "packageGateway": "your-tenant.pkg.example",
    "packageManagerPaths": {
      "npm": "/opt/node/lib/node_modules/npm/bin/npm-cli.js",
      "pip": "/opt/python/bin/pip"
    },
    "packagePolicy": true,
    "packagePolicyUnavailable": "deny",
    "secretsWithholding": true
  }
}
```

For existing deployments, distribute real executable paths with the CLI update.
Without [managed tool versions](managed-tools.md), gateway launches require a manager in
`packageManagerPaths`. Use `nullify packages shims <new-directory>` to route the
configured command names through the CLI. Follow the [deployment and Zscaler
pilot guide](../packaging/package-firewall/README.md) to set the machine PATH,
verify package downloads and test network enforcement.

Use the websocket backend for local tools. Required package checks exclude
external chat backends. The CLI uses the installed machine helper for package
decisions without a personal sign-in. The helper checks system enrollment,
configuration, a live enforcement canary and public registry reachability.
Use `nullify-pkg status` to investigate a refusal.

The deny setting covers unavailable or missing policies, unsupported ecosystems,
unreadable inputs, install inputs over 4 MiB and lockfiles over 64 MiB. The package manager launcher
checks larger installs in batches of up to 50 packages. All batches share
the same 20-second deadline. Missing decisions stop the launcher even when
earlier batches passed. Interactive and hook checks retain the 50-package limit.
Preflight checks read inputs under the working directory, including npm
lockfiles, pip requirements, basic Pixi manifests, Go module requirements,
Cargo dependencies and literal Gemfile entries. Use exact versions for Go,
Cargo and gems. Missing decisions and unsupported sources stop the launcher.
Test the limits on your own projects before deployment.

Deploy the helper update and rerun its per-user configuration before adding
new executable paths. The [manager setup table](../packaging/package-firewall/README.md#configure-the-native-clients)
lists all 25 launchers and their required settings. Install the protected shim
directory first in PATH before starting the coding agent, shells and IDEs.
Use `nullify doctor --managed` under each pilot account and resolve every
missing executable, stale launcher or failed gateway check.

Restrict outbound connections to the tenant gateway and approved services,
including off-network devices, containers and WSL. A proxy or endpoint control
must also cover direct downloads and alternate registries. Registry probes cannot
prove that this restriction is complete. Review pre-existing caches and lifecycle
scripts separately.
