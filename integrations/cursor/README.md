# Nullify for Cursor

Connect Cursor to your Nullify Cloud workspace to look up repositories and existing findings.

## Connect

1. Enable the Nullify plugin in Cursor. If you previously added the hosted server manually, keep only one entry enabled.
2. Open Cursor's MCP settings, select `nullify` and sign in to Nullify in your browser.
3. Ask Cursor to list your Nullify organizations. If you have access to several organizations, specify the one to use in your next request.

The plugin connects to `https://mcp.nullify.ai/mcp` over Streamable HTTP. Cursor manages the OAuth session. The plugin installs no hooks and runs no local commands.

## Access and data

Requests run with your Nullify account permissions. The server may offer tools that change workspace data. Check the organization and review the requested action before approving a tool call. Tool results can contain private repository and finding details that become part of the Cursor conversation.

To disconnect, disable the Nullify server in Cursor's MCP settings and remove the plugin. If you also added the server manually, remove that entry separately.

[Setup guide](https://docs.nullify.ai/cli/cli/install-hosted-mcp#cursor) · [Privacy](https://www.nullify.ai/legal#privacy) · [Support](mailto:support@nullify.ai)
