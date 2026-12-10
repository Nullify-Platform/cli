# Managed settings for the Nullify CLI

An organisation enforces the Nullify CLI, the package firewall and the editor integrations on the devices it
manages with a managed settings file. The model is the same as Claude Code's managed settings: an administrator
deploys the file with MDM or configuration management, and users cannot override it.

## 1. Where the CLI reads managed settings

| Platform | File | Fragments |
|---|---|---|
| macOS | `/Library/Application Support/Nullify/managed-settings.json` | `/Library/Application Support/Nullify/managed-settings.d/*.json` |
| macOS (MDM) | Managed preferences domain `ai.nullify.cli`, as MDM delivers it: `/Library/Managed Preferences/ai.nullify.cli.plist` (computer) and `/Library/Managed Preferences/<user>/ai.nullify.cli.plist` (user). The CLI never reads `~/Library/Preferences`. | — |
| Linux and WSL | `/etc/nullify/managed-settings.json` | `/etc/nullify/managed-settings.d/*.json` |
| Windows | `%ProgramFiles%\Nullify\managed-settings.json` (normally `C:\Program Files\Nullify\managed-settings.json`) | `%ProgramFiles%\Nullify\managed-settings.d\*.json` |

Rules:

- The files must be owned by root (Administrators on Windows) and not writable by group or others. The CLI refuses
  a managed file that a standard user can write and reports it in `nullify doctor --managed` (a user who can write
  the file can switch the policy off).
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

managed settings > command-line flags > project settings (`.nullify/settings.json`, `.nullify/settings.local.json`)
> user settings (`~/.nullify/settings.json`) > defaults.

Every key that the managed settings set is locked. When a user tries to change a locked value (a flag, `nullify org
use`, `/permissions`, a mode change, a settings file), the CLI refuses and says: "Your organisation manages <key> on
this device (<path>). You cannot change it here."

## 3. Keys

```json
{
  "host": "acme.nullify.ai",
  "org": "acme",
  "minimumVersion": "0.34.0",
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
| `host` | string | The only Nullify host the CLI uses. `--host`, `NULLIFY_HOST` and `auth login --host` with another host are refused. |
| `org` | string | The only organisation (name or id). `--org` and `nullify org use` with another organisation are refused. |
| `minimumVersion` | semver string | Below this version the CLI refuses to run any command except `version`, `update` and `doctor`, and says to run `nullify update`. |
| `permissions.allow` / `ask` / `deny` | rule strings | Same syntax as user settings (`Bash(...)`, `Read(...)`, `Edit(...)`). Managed `deny` and `ask` rules always apply first. |
| `permissions.defaultMode` | `default` or `plan` | The mode at start. `acceptEdits` is refused here when `disableBypassPermissionsMode` is set. |
| `permissions.disableBypassPermissionsMode` | `"disable"` | Turns off every mode that skips approval: today `acceptEdits` (Shift+Tab skips it, `--permission-mode acceptEdits` is refused), and any such mode added later. |
| `allowManagedPermissionRulesOnly` | bool | User, project and local `allow`/`ask`/`deny` rules are ignored. Only managed rules and the built-in defaults apply. "Always allow" in an approval panel then approves only once. |
| `hooks` | object | Same shape as the `hooks` key of user settings (PreToolUse, PostToolUse, UserPromptSubmit, Stop). Managed hooks run first and need no per-hook approval. |
| `allowManagedHooksOnly` | bool | User, project and local hooks do not run. |
| `requiredGuardrails.packagePolicy` | bool | The package policy check before an install command or a dependency edit cannot be turned off. |
| `requiredGuardrails.packagePolicyUnavailable` | `"warn"` (default), `"ask"` or `"deny"` | What happens when the policy cannot be checked (Nullify unreachable, a server error, no sign-in, a version that cannot be resolved). `warn`: agent hooks allow the command with a visible warning, and the Nullify chat asks the user. `ask`: agent hooks return the agent's "ask" decision, and the chat asks. `deny`: fail closed everywhere. A real policy verdict (`block` or `hide`) always denies. A command that is not an install is never checked, so it is never blocked. |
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
- Package managers resolve through the firewall: npm, pnpm, yarn, pip, uv and conda configuration (user and global
  config files, and environment overrides such as `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `UV_INDEX_URL`,
  `UV_DEFAULT_INDEX`, `npm_config_registry`, `NPM_CONFIG_REGISTRY`, `YARN_NPM_REGISTRY_SERVER`, `CONDA_CHANNELS`),
  including a user file that shadows the system one. When the device helper `nullify-pkg` is installed, the result
  of `nullify-pkg status` (read-only).
- Required git hooks present in the current repository.
- Required integrations (drift when missing): Claude Code managed settings (`managed-settings.json` or a
  `managed-settings.d/` fragment) hold the `nullify packages check --hook claude-code` and `nullify secrets scan-file
  --hook claude-code` hooks (absolute path allowed); the Codex `requirements.toml` holds the `--hook codex` hooks;
  Cursor's enterprise `hooks.json` (`/Library/Application Support/Cursor/hooks.json`, `/etc/cursor/hooks.json`,
  `C:\ProgramData\Cursor\hooks.json`) holds the `--hook cursor` hooks; the VS Code extension `nullify.nullify-vscode`
  is installed. Reported as information only, never drift: Claude Code `managed-mcp.json`, a Codex MCP allowlist
  entry, Cursor `~/.cursor/permissions.json`, and on Windows the Codex `managed_config.toml` (it is in the user
  profile, so it is not treated as managed).

## 5. `nullify integrate <target> --managed --print`

Prints the exact payloads an administrator deploys with MDM for each agent or editor, with the target path for
each platform. It never writes a system path. `nullify integrate all --managed --print` prints every target. The
keys below were checked against each vendor's documentation on 2026-12-10 (sources in section 6) and match the
managed-devices kit in the public docs.

- Every hook and MCP command uses the absolute path of the CLI: `--cli-path <path>` when given, otherwise the
  standard install path for the platform (`/opt/nullify/bin/nullify` on macOS and Linux,
  `C:\Program Files\Nullify\nullify.exe` on Windows). The CLI says which path it used.
- No payload restricts other MCP servers unless the admin passes `--restrict-mcp`.

### Claude Code (`claude-code`)

A fragment for `managed-settings.d/50-nullify.json` next to `managed-settings.json`
(`/Library/Application Support/ClaudeCode/`, `/etc/claude-code/`, `C:\Program Files\ClaudeCode\`), or the same keys
in the macOS managed preferences domain `com.anthropic.claudecode`. `onFailure: "block"` needs Claude Code 2.1.295
or later. The package hook runs on every shell command and returns at once for a command that is not an install.
On Windows the matcher is `Bash|PowerShell`.

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "/opt/nullify/bin/nullify packages check --hook claude-code", "timeout": 30, "onFailure": "block" }] }
    ],
    "PostToolUse": [
      { "matcher": "Edit|Write", "hooks": [{ "type": "command", "command": "/opt/nullify/bin/nullify secrets scan-file --hook claude-code", "timeout": 30 }] }
    ]
  }
}
```

With `--restrict-mcp`, the fragment also has
`"allowedMcpServers": [{ "serverCommand": ["/opt/nullify/bin/nullify", "mcp", "serve"] }]`, and the CLI warns that
this blocks every other local MCP server that is not in the list.

`managed-mcp.json` (same folders) is printed with a warning that it takes exclusive control of MCP in Claude Code:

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
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/opt/nullify/bin/nullify packages check --hook codex"
timeout = 30

[[hooks.PostToolUse]]
matcher = "^apply_patch$"

[[hooks.PostToolUse.hooks]]
type = "command"
command = "/opt/nullify/bin/nullify secrets scan-file --hook codex"
timeout = 30
```

With `--restrict-mcp`, it adds the MCP allowlist entry
`[mcp_servers.nullify.identity]` with `command = { executable = "/opt/nullify/bin/nullify", args = [ { match = "exact", value = "mcp" }, { match = "exact", value = "serve" } ] }`
and warns that Codex then turns off every MCP server that no entry matches. The managed defaults
(`/etc/codex/managed_config.toml`, or `com.openai.codex` key `config_toml_base64`) add the server:
`[mcp_servers.nullify]` with `command = "/opt/nullify/bin/nullify"` and `args = ["mcp", "serve"]`. On Windows the
shell that Codex uses to run hook commands is not documented, so the Windows hook command form is untested; the CLI
prints it with a note to test it on one machine first.

### Cursor (`cursor`)

Enterprise `hooks.json` at `/Library/Application Support/Cursor/hooks.json`, `/etc/cursor/hooks.json` or
`C:\ProgramData\Cursor\hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      { "command": "/opt/nullify/bin/nullify packages check --hook cursor", "timeout": 30,
        "matcher": "\\b(npm|npx|pnpm|yarn|bun|bunx|pip|pip3|uv|uvx|poetry|pipenv|pdm|conda|mamba|micromamba|pixi)\\b", "failClosed": true }
    ],
    "afterFileEdit": [
      { "command": "/opt/nullify/bin/nullify secrets scan-file --hook cursor", "timeout": 30 }
    ]
  }
}
```

Optional `~/.cursor/permissions.json` that lets the read-only Nullify MCP tools run without a prompt. It lists each
read-only tool of the `default` tool set as `nullify:<tool>`, never `nullify:*` (which would include write tools).

### VS Code (`vscode`)

Policy `AllowedExtensions` (setting `extensions.allowed`). The CLI prints the value to merge into the organisation's
existing allow list, `{"nullify.nullify-vscode": true}`, and the forms for each platform: Linux
`/etc/vscode/policy.json` (`{"AllowedExtensions": {"nullify.nullify-vscode": true}}`), Windows registry
`Software\Policies\Microsoft\VSCode` value `AllowedExtensions` (REG_SZ JSON), macOS configuration profile payload
type `com.microsoft.VSCode` key `AllowedExtensions` (string JSON). An `AllowedExtensions` value replaces the user's
setting, so the printed value is only the Nullify entry and the CLI says to merge it.

## 6. Sources for third-party keys (checked 2026-12-10)

- Claude Code: https://code.claude.com/docs/en/managed-settings.md, https://code.claude.com/docs/en/managed-mcp.md,
  https://code.claude.com/docs/en/permissions.md, https://code.claude.com/docs/en/hooks.
- Codex: https://developers.openai.com/codex/enterprise/managed-configuration (served from
  learn.chatgpt.com/docs/enterprise/managed-configuration) and the Codex MCP page.
- Cursor: https://cursor.com/docs/enterprise/model-and-integration-management and the Cursor hooks and permissions
  pages it links (enterprise `hooks.json`, `beforeShellExecution`, `afterFileEdit`, `failClosed`, `matcher`,
  `~/.cursor/permissions.json` `mcpAllowlist`).
- Codex hooks: https://learn.chatgpt.com/docs/hooks (`[features] hooks`, `[[hooks.PreToolUse]]`, `[hooks] managed_dir`).
- VS Code: https://code.visualstudio.com/docs/enterprise/policies, https://code.visualstudio.com/docs/enterprise/extensions.
  The macOS payload type `com.microsoft.VSCode` comes from the sample profile shipped in VS Code 1.145
  (`Contents/Resources/app/policies`), as the managed-devices kit checked.
