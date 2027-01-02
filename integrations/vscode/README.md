# Nullify for VS Code, Cursor and Devin Desktop

Nullify product security in your editor. The extension drives the public
[`nullify` CLI](https://github.com/Nullify-Platform/cli) and reads its JSON
output. It holds no Nullify token, sends no telemetry and calls no private
endpoint: every product action runs as `nullify ...` under your own CLI login,
so your Nullify role decides what you can do.

## Install

Look for `nullify.nullify-vscode` in the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=nullify.nullify-vscode)
for VS Code or [Open VSX](https://open-vsx.org/extension/nullify/nullify-vscode)
for Cursor and Devin Desktop (formerly Windsurf).

If the listing is unavailable, run `make check` in `integrations/vscode`
with Node.js 22 and npm. In your editor, run **Extensions: Install from VSIX**
and select the resulting `nullify-vscode-*.vsix` file.

## Requirements

- A [current `nullify` CLI release](https://github.com/Nullify-Platform/cli/releases/latest) on your PATH
  (or set `nullify.binaryPath`), signed in with `nullify auth login`.
- VS Code 1.85 or later, or a recent Cursor or Devin Desktop.

Run **Nullify: Get Started** in the command palette for a short walkthrough.

### What each editor supports

| Feature | VS Code | Cursor | Devin Desktop |
| --- | --- | --- | --- |
| Findings, secrets, packages, staged change, reviews | 1.85 or later | Yes | Yes |
| Nullify MCP server for the editor's own agent | 1.101 or later | Through Cursor's extension API | When it has the VS Code API; otherwise use **Set Up Coding Agents** |
| "Ask … to fix" fills in the chat | When chat is on | Through a Cursor prompt link | Copies the prompt for you to paste |

The extension looks for each newer editor feature when it starts, and leaves
out what the editor does not have. It adds no chat participant, because VS Code
removes those in February 2027.

## What it does

| Area | What you get | CLI command it runs |
| --- | --- | --- |
| Sign-in | Status bar shows your host and organisation; sign in, sign out, change host | `whoami -o json`, `auth login` (in a terminal), `auth logout`, `auth switch` |
| Local secrets | Squiggles for secrets in the buffer on open and save (optionally while typing); the buffer never leaves the machine | `secrets scan-file --stdin` |
| Findings | This repository's open findings of every type, on the lines they point at, with priority, severity and the triage summary in the hover | `findings list --status=open --repo=<owner/name>` |
| Package check | Malware and known vulnerabilities for added or changed dependencies in `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod` and `Cargo.toml`. For supported ecosystems, the extension also shows firewall denials on exact versions. Unanalysed packages stay marked as unknown | `api scpm create-batch --data-file=-`, `packages check --json` |
| Explain | The triage report in a panel | `findings triage` |
| Fix with Nullify | A finished fix, or a new fix run after you confirm, shown as a diff you accept or reject per file | `findings fix-diff`, `fix` |
| Allowlist | False positive, accepted risk, already fixed or other, with a reason | `findings allowlist` |
| Ask the editor's agent to fix | Fills in the chat of Copilot or Cursor with the finding and its triage report. You read it and send it | `findings triage` |
| Create ticket | After you confirm | `findings create-ticket` |
| Open in Nullify | The finding in your dashboard | none |
| Nullify view | Findings by priority with filters; dependencies with their package check; threats that list this repository, its pentest findings and recent pentests | `findings list`, `api scpm create-batch`, `threat list`, `pentest list-pentest-scans` |
| Staged change | Secrets and refused packages in the change you are about to commit, in the Problems panel and the status bar. A clean change shows nothing | `secrets scan-staged`, `packages check --json`, `api scpm create-batch` |
| Git hooks | Adds the CLI's hook to this repository. The CLI shows it and asks first | `hooks install` |
| Refused package | Why your organisation refuses it, and a request for an exception | `packages request` |
| Coding agents | Finds the agents on this machine and connects them after you read the plan | `integrate <agent> --dry-run`, then `integrate <agent> --yes` |
| MCP server | Offers the Nullify tools to the editor's own agent | `mcp serve` |
| Review my changes | A security review of your local or staged change, shown as problems, from the Source Control view | `review -o json`, `review --staged -o json` |
| Chat | "Open Nullify Chat" starts the chat in a terminal; "Add Selection to Nullify Chat" (Cmd/Ctrl+Alt+K) pastes the selection into it | `chat` |
| Editor bridge | The chat reads your selection, active file and diagnostics, and shows its proposed edits here as diffs you accept or reject | see below |

The extension shows only normalized Nullify findings: never a scanner name or
a rule id.

## Your coding agents

**The editor's own agent** gets the local Nullify MCP server (`nullify mcp
serve`) from the extension. The extension offers it only in a trusted
workspace, when you are signed in. It adds nothing when your MCP settings
already have an enabled Nullify server: it reads the workspace and user MCP
files of the editor to find out.

**Nullify: Set Up Coding Agents** is for the other agents on this machine, such
as Claude Code or Codex. It lists only agents that it finds and that your CLI
can set up. It shows each file that would change, and changes nothing until you
choose **Make Changes**. The extension offers this once, after you sign in.

## Before you commit

The extension scans staged files for secrets on your computer. It skips binary
files without a warning.

When you are signed in, the extension sends the names and versions of new and
changed packages to Nullify to check for malware and known vulnerabilities.
Only exact npm and PyPI versions get a package policy check. Version ranges
skip that check. The status bar reports when you are signed out, a check fails
or a request exceeds the package limit.

An extension cannot stop a commit. **Nullify: Set Up Git Hooks** adds the CLI's
Git hook, which can, also outside the editor. It checks commits against your
workspace Git policy while you are signed in. The extension offers it once, the
first time that it finds a problem in a staged change.

The hook before each push is a separate choice, and is not selected for you.
With no active Git policy, it runs an AI review (`nullify review`) of each
branch or tag that you push, which uses credits.

## Review my changes

Use the button in the Source Control view, or **Review Staged Changes** on the
staged group. The status bar shows the state of the last review: running,
clean, partly checked, issues, not finished or failed. When you save a file
after a review, it says that files changed.

## Developer firewall

In a trusted window, choose **Nullify: Developer Firewall** in the command palette. Preview setup, install launchers with confirmation, check routing or run a canary. Restart the editor after setup. The command runs the CLI on the extension host. On a remote host, repeat the check locally to verify both machines. A bundled Git binary or a library can operate outside the shell PATH.

## Editor bridge

When `nullify.bridge` is on and the workspace is trusted, the extension serves
the Nullify IDE bridge protocol (version 1): a WebSocket server on
`127.0.0.1`, on a port the system picks, with a lock file at
`~/.nullify/ide/<port>.lock` (mode 0600, directory 0700) that holds a fresh
random token. It refuses a connection without the token, with an `Origin`
header, with another `Host`, path or subprotocol. It serves `initialize`,
`ide/getContext`, `ide/getDiagnostics`, `ide/openDiff`, `ide/closeDiff`,
`ide/openFile` and sends `ide/selectionChanged`. Paths are limited to the
workspace folders. The extension never writes a file for a bridge request:
an accepted diff goes back to the CLI, which writes it through its own
permission rules. In the chat, run `/ide` to connect.

## Links

The dashboard and other tools can open the editor with:

```
vscode://nullify.nullify-vscode/openFinding?owner=acme&repo=api&path=src/db.go&startLine=42&endLine=44&findingId=abc
vscode://nullify.nullify-vscode/open?prompt=Explain%20the%20urgent%20findings%20in%20this%20repo
```

Cursor uses `cursor://` with the same path. Devin Desktop uses the scheme that it
registers; `windsurf://` links keep working where it still registers that one.
`openFinding` only opens a file inside a matching open repository (or offers a
known checkout in a new window). `open` shows the prompt and starts the chat
only when you confirm it.

## Workspace trust

In an untrusted workspace the extension does not run git or the CLI in the
workspace folder, does not check the staged change, does not offer the MCP
server and does not start the bridge. The local secrets scan still
runs on open buffers, from your home folder.

## Settings

| Setting | Default | Purpose |
| --- | --- | --- |
| `nullify.enable` | `true` | Show Nullify results in the editor. |
| `nullify.binaryPath` | `nullify` | Path to the CLI. Machine scope: a workspace cannot change it. |
| `nullify.scanOnType` | `false` | Also scan the unsaved buffer for secrets while typing. |
| `nullify.findingsLimit` | `500` | Most findings to read per repository (at most 2000). |
| `nullify.packagePolicy` | `true` | Check changed packages in manifests. |
| `nullify.checkStagedChanges` | `true` | Check the staged change for secrets and refused packages. |
| `nullify.bridge` | `true` | Serve the editor bridge to the chat. |
| `nullify.dashboardUrl` | empty | Dashboard address when it cannot be worked out from the host. Machine scope. |

## Develop

```sh
npm ci
npm run lint      # prettier and tsc --noEmit
npm test          # tsc, then node --test
npm run bundle    # esbuild to dist/extension.js
npm run package   # build the marketplace VSIX
```

Press `F5` in VS Code with this folder open to start an Extension Development
Host. The `ws` and `zod` dependencies are bundled into `dist/extension.js`, so
the package needs no `node_modules`.
