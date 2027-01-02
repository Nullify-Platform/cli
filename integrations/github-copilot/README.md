# Nullify for GitHub Copilot CLI

Read existing findings, their history and fix status in Copilot CLI. The plugin starts
`nullify mcp serve --tools findings` over stdio. The CLI uses your current Nullify sign-in.
The plugin adds no hooks, credentials or instructions to your project.

## Install

1. [Install the Nullify CLI](https://docs.nullify.ai/cli/install) and run `nullify auth login`.
2. Check the organization and workspace you intend to use. If you already have a Nullify MCP
   server from `nullify integrate copilot`, keep that setup or remove the duplicate before installing.
3. Register the marketplace and check that the catalog name is `nullify-copilot`.

```sh
copilot plugin marketplace add Nullify-Platform/cli
copilot plugin marketplace browse nullify-copilot
copilot plugin install nullify@nullify-copilot
copilot plugin list
```

Start a new Copilot CLI session. Open `/mcp` to check the server and tools.
Only approve access to data you intend to share with Copilot. The server uses the read-only
findings tool set. To install guidance and security hooks, use the
[full Copilot integration](https://docs.nullify.ai/clients/coding-agents/github-copilot) instead.

## Remove

```sh
copilot plugin uninstall nullify@nullify-copilot
copilot plugin marketplace remove nullify-copilot
```

Removing the plugin leaves your Nullify CLI sign-in and any separate Copilot configuration intact.
