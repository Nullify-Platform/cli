# Nullify plugin for Claude Code

Adds the `/nullify-review` command, a hook that checks packages before a shell command installs them or a file
write or edit adds them to a manifest, a hook that scans each edited file for secrets, and the hosted Nullify MCP server
at `https://mcp.nullify.ai/mcp`. The hooks run the `nullify` CLI, so install the CLI first. The MCP server needs no
local binary: run `/mcp` in Claude Code and select `nullify` to sign in with your browser.
The hosted server has every Nullify tool, including tools that change a finding or start a cloud scan. These tools carry
the destructive annotation, so Claude Code asks you before it runs one unless your permission settings allow it.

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

A self-hosted install or a dedicated instance outside nullify.ai is not served by the hosted MCP server. Run
`nullify init` there instead: it configures the local server, `nullify mcp serve`.
