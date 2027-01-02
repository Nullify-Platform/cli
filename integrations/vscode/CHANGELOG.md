# Changelog

## 0.2.0

- The editor's own agent gets the local Nullify MCP server in VS Code 1.101 or later and in Cursor. Nothing is added when your MCP settings already have a Nullify server.
- Set Up Coding Agents: finds the agents on this machine, shows what would change, and applies it after you agree.
- The staged change is checked for secrets and refused packages before you commit. Set Up Git Hooks adds the CLI's hook.
- Review My Changes is in the Source Control view, with Review Staged Changes. The status bar shows whether the last review is running, clean, not finished or failed. A review that did not finish no longer reads as clean.
- A refused package says why, and you can request an exception from its quick fix.
- Ask your editor's agent to fix a finding: fills in the chat with the finding and its triage report.
- A Get Started walkthrough.
- Windsurf is now called Devin Desktop.

## 0.1.0

First release of the rebuilt extension. It drives the public `nullify` CLI.

- Sign-in status from `nullify whoami`, with sign in, sign out and change host.
- Local secrets scan of the open buffer on open and save.
- This repository's Nullify findings as problems, with priority, severity and the triage summary in the hover.
- Package checks on added or changed dependencies in package.json, requirements files, pyproject.toml, go.mod and Cargo.toml.
- Code actions: Explain, Fix with Nullify (diff with accept or reject), Allowlist, Create ticket, Open in Nullify.
- Nullify view: findings by priority with filters, dependencies, threats and pentests.
- Review my changes (`nullify review`).
- Nullify chat in a terminal, Add Selection to Nullify Chat, and the editor bridge (protocol version 1).
- Links: `openFinding` and `open?prompt=`.
