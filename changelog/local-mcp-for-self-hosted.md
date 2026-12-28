### Changed

- The Claude Code and Codex plugins start the local MCP server, `nullify mcp serve`, so they work with Nullify Cloud and with a self-hosted installation. The local server uses your `nullify auth login` and has the read-only tools. On Nullify Cloud, `nullify integrate claude-code` and `nullify integrate codex` can set up the hosted MCP server, which has every tool.

### Fixed

- `nullify integrate <target> --managed --print` prints only the local MCP server for a self-hosted installation, which has no hosted MCP server.
