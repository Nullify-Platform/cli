# Nullify plugin for Claude Code

Adds the `/nullify-review` command, a hook that checks packages before a shell command installs them or a file
write or edit adds them to a manifest, a hook that scans each edited file for secrets, and the Nullify MCP server. The hooks run the `nullify` CLI, so install the CLI
first.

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
