# Nullify plugin for Codex

Install the [Nullify CLI](https://github.com/Nullify-Platform/cli#installation), put it on your PATH, and run `nullify auth login`. Use a Codex version with the `codex plugin add` command.

```sh
codex plugin marketplace add Nullify-Platform/cli
codex plugin add nullify@nullify-cli
```

If you installed the older Claude-compatible entry in Codex, run `codex plugin marketplace upgrade nullify-cli` before repeating the plugin add command.

The plugin adds the Nullify review skill and connects Codex to the hosted Nullify MCP server at `https://mcp.nullify.ai/mcp`. Run `codex mcp login nullify` once to sign in with your browser. The hosted server has every Nullify tool, not only the read-only set: it includes tools that change a finding or start a cloud scan. These tools carry the destructive annotation, so Codex can ask you before it runs one; check your Codex approval settings. Its Codex hooks check install commands and manifest patches before they run and scan files after a patch. Review and trust the hook definitions before relying on them.

If you already use `nullify integrate codex`, use the user-configured or plugin-provided MCP server to avoid duplicate tools. A self-hosted install or a dedicated instance outside nullify.ai is not served by the hosted MCP server: use `nullify integrate codex`, which configures the local server there. Administrators can deploy required hooks with `nullify integrate codex --managed --print`.

This Git marketplace is publicly accessible. OpenAI's public Plugins Directory uses a separate submission and review process and excludes plugins that contain lifecycle hooks. [OpenAI plugin packaging guidance](https://developers.openai.com/plugins/build/plugins#bundled-mcp-servers-and-lifecycle-hooks)
