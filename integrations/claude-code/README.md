# Nullify plugin for Claude Code

Adds the `/nullify-review` command, a hook that checks packages before a shell command installs them or a file
write or edit adds them to a manifest, a hook that scans each edited file for secrets, a check of the uncommitted changes when Claude finishes, and the local Nullify MCP server,
`nullify mcp serve`. The hooks and the MCP server run the `nullify` CLI, so install the CLI first and run
`nullify auth login`. They work with Nullify Cloud and with a self-hosted installation. The MCP server has the
read-only tools.

Install it in Claude Code 2.1.275 or later:

```
/plugin install nullify --marketplace Nullify-Platform/cli
```

Or from a terminal:

```
claude plugin marketplace add Nullify-Platform/cli
claude plugin install nullify@nullify-cli
```

The hooks are user-level: when the CLI is missing or fails, Claude Code shows the error and runs the command. To
make the package check block on failure across an organisation, deploy the managed settings that
`nullify integrate claude-code --managed --print` prints.

On Nullify Cloud you can use the hosted MCP server instead, which also has the tools that change a finding or start a
cloud scan: run `nullify integrate claude-code`. The hosted server does not serve a self-hosted installation.
