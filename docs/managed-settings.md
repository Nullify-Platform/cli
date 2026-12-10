# Managed settings for the Nullify CLI

An organisation enforces the Nullify CLI, the package firewall and the editor integrations on the devices it
manages with a managed settings file. The model is the same as Claude Code's managed settings: an administrator
deploys the file with MDM or configuration management, and users cannot override it.

## 1. Where the CLI reads managed settings

| Platform | File | Fragments |
|---|---|---|
| macOS | `/Library/Application Support/Nullify/managed-settings.json` | `/Library/Application Support/Nullify/managed-settings.d/*.json` |
| macOS (MDM) | Managed preferences domain `ai.nullify.cli`: `/Library/Managed Preferences/ai.nullify.cli.plist`, and `/Library/Managed Preferences/<user>/ai.nullify.cli.plist` | — |
| Linux and WSL | `/etc/nullify/managed-settings.json` | `/etc/nullify/managed-settings.d/*.json` |
| Windows | `%ProgramFiles%\Nullify\managed-settings.json` (normally `C:\Program Files\Nullify\managed-settings.json`) | `%ProgramFiles%\Nullify\managed-settings.d\*.json` |

Rules:

- The files must be owned by root (Administrators on Windows) and not writable by group or others. The CLI refuses
  a managed file that a standard user can write and reports it in `nullify doctor --managed` (a user who can write
  the file can switch the policy off).
- The CLI reads the base file, then each fragment in `managed-settings.d/` in lexical order of file name, then (on
  macOS) the managed preferences domain: the computer-level plist, then the user-level plist. A later source wins
  for a single value. Lists (permission rules, hooks, required integrations, required git hooks) are joined and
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
    "packagePolicyUnavailable": "deny",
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
| `requiredGuardrails.packagePolicyUnavailable` | `"ask"` (default) or `"deny"` | What happens when the policy cannot be checked (firewall unreachable, version unknown). |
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
- Required integrations: Claude Code managed settings and managed MCP files contain the Nullify MCP server and
  hooks; the Codex `requirements.toml` requires the Nullify MCP server; Cursor's `~/.cursor/permissions.json`
  allows it; the VS Code extension `nullify.nullify-vscode` is installed (and allowed by the `AllowedExtensions`
  policy when one is set).

## 5. `nullify integrate <target> --managed --print`

Prints the exact payloads an administrator deploys with MDM for each agent or editor, with the target path for
each platform. It never writes a system path. `nullify integrate all --managed --print` prints every target. The
keys below were checked against each vendor's documentation on 2026-12-10 (sources in section 6).

### Claude Code (`claude-code`)

`managed-settings.json` at `/Library/Application Support/ClaudeCode/managed-settings.json` (macOS),
`/etc/claude-code/managed-settings.json` (Linux and WSL), `C:\Program Files\ClaudeCode\managed-settings.json` (Windows),
or the macOS managed preferences domain `com.anthropic.claudecode` with the same keys. The CLI prints it as a
fragment for `managed-settings.d/50-nullify.json`, so it merges with the organisation's own policy:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "nullify packages check --hook claude-code", "timeout": 30 }] }
    ],
    "PostToolUse": [
      { "matcher": "Edit|Write", "hooks": [{ "type": "command", "command": "nullify secrets scan-file --hook claude-code", "timeout": 30 }] }
    ]
  },
  "allowedMcpServers": [{ "serverName": "nullify" }, { "serverCommand": ["nullify", "mcp", "serve"] }]
}
```

`managed-mcp.json` at `/Library/Application Support/ClaudeCode/managed-mcp.json`, `/etc/claude-code/managed-mcp.json` or
`C:\Program Files\ClaudeCode\managed-mcp.json`. This file takes exclusive control of MCP in Claude Code, so the CLI
prints a warning that any other server the organisation needs must be added to the same file:

```json
{ "mcpServers": { "nullify": { "type": "stdio", "command": "nullify", "args": ["mcp", "serve"] } } }
```

### Codex (`codex`)

`requirements.toml` at `/etc/codex/requirements.toml` (Linux and macOS) or `%ProgramData%\OpenAI\Codex\requirements.toml`
(Windows), or base64 in the macOS MDM domain `com.openai.codex` key `requirements_toml_base64`. It allows the
Nullify MCP server (Codex has no key that forces a server on, so the server itself goes in the managed defaults):

```toml
[mcp_servers.nullify.identity]
command = { executable = "nullify", args = [ { match = "exact", value = "mcp" }, { match = "exact", value = "serve" } ] }
```

`managed_config.toml` at `/etc/codex/managed_config.toml` (Linux and macOS; `~/.codex/managed_config.toml` on Windows),
or base64 in `com.openai.codex` key `config_toml_base64`:

```toml
[mcp_servers.nullify]
command = "nullify"
args = ["mcp", "serve"]
```

### Cursor (`cursor`)

`~/.cursor/permissions.json` (per user, distributed by MDM). Allows the Nullify MCP tools to run:

```json
{ "mcpAllowlist": ["nullify:*"] }
```

and `~/.cursor/mcp.json` (global) with
`{ "mcpServers": { "nullify": { "type": "stdio", "command": "nullify", "args": ["mcp", "serve"] } } }`.

### VS Code (`vscode`)

Policy `AllowedExtensions` (setting `extensions.allowed`). The CLI prints the value to merge into the organisation's
existing allow list, `{"nullify.nullify-vscode": true}`, and the forms for each platform: Linux
`/etc/vscode/policy.json` (`{"AllowedExtensions": {"nullify.nullify-vscode": true}}`), Windows registry
`Software\Policies\Microsoft\VSCode` value `AllowedExtensions` (REG_SZ JSON), macOS configuration profile key
`AllowedExtensions` (string JSON). An `AllowedExtensions` value replaces the user's setting, so the printed value is
only the Nullify entry and the CLI says to merge it.

## 6. Sources for third-party keys (checked 2026-12-10)

- Claude Code: https://code.claude.com/docs/en/managed-settings.md, https://code.claude.com/docs/en/managed-mcp.md,
  https://code.claude.com/docs/en/permissions.md, https://code.claude.com/docs/en/hooks.
- Codex: https://developers.openai.com/codex/enterprise/managed-configuration (served from
  learn.chatgpt.com/docs/enterprise/managed-configuration) and the Codex MCP page.
- Cursor: https://cursor.com/docs/enterprise/model-and-integration-management (the request was redirected to a page
  on docs.grok.com that documents `~/.cursor/permissions.json` and `mcpAllowlist`; confirm against Cursor's own
  docs before publishing).
- VS Code: https://code.visualstudio.com/docs/enterprise/policies, https://code.visualstudio.com/docs/enterprise/extensions.
  The macOS profile payload domain for VS Code is not named in those pages; the CLI does not print one.
