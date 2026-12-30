# Nullify plugin for Codex

Install the [Nullify CLI](https://github.com/Nullify-Platform/cli#installation), put it on your PATH, and run `nullify auth login`. Use Codex 0.175.0 or later: an older version installs the plugin but does not run its hooks.

```sh
codex plugin marketplace add Nullify-Platform/cli
codex plugin add nullify@nullify-cli
```

If you installed the older Claude-compatible entry in Codex, run `codex plugin marketplace upgrade nullify-cli` before repeating the plugin add command.

The plugin adds the Nullify review skill and starts the local Nullify MCP server, `nullify mcp serve`, which has the read-only tools and uses your `nullify auth login`. It works with Nullify Cloud and with a self-hosted installation. Its Codex hooks check install commands and manifest patches before they run, scan files after a patch, and check the uncommitted changes when Codex finishes. Codex does not run the hooks until you review and trust them.

If you already use `nullify integrate codex`, use the user-configured or plugin-provided MCP server to avoid duplicate tools. On Nullify Cloud, `nullify integrate codex` can set up the hosted MCP server, which also has the tools that change a finding or start a cloud scan. The hosted server does not serve a self-hosted installation. Administrators can deploy required hooks with `nullify integrate codex --managed --print`.

This Git marketplace is publicly accessible. OpenAI's public Plugins Directory uses a separate submission and review process and excludes plugins that contain lifecycle hooks. [OpenAI plugin packaging guidance](https://developers.openai.com/plugins/build/plugins#bundled-mcp-servers-and-lifecycle-hooks)
