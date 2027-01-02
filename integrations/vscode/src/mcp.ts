import * as path from 'path';

import type { EditorKind } from './editor';

// The Nullify MCP server that the extension offers to the editor's agent, and
// the check that the user's own MCP configuration does not already have one.

export const MCP_PROVIDER_ID = 'nullify.mcp';
export const MCP_SERVER_NAME = 'nullify';

// serverArgs names the repository, because an editor can start the server
// outside the repository folder.
export function serverArgs(ownerRepo: string): string[] {
  return ownerRepo ? ['mcp', 'serve', `--repo=${ownerRepo}`] : ['mcp', 'serve'];
}

export interface ConfigPlaces {
  readonly editor: EditorKind;
  readonly roots: readonly string[];
  readonly home: string;
  // userDir is the editor's user data folder of the active profile.
  readonly userDir: string;
}

// WORKSPACE_CONFIGS are the MCP files of a workspace that each editor reads.
export const WORKSPACE_CONFIGS: Record<EditorKind, readonly string[]> = {
  vscode: ['.vscode/mcp.json', '.mcp.json'],
  cursor: ['.cursor/mcp.json'],
  devin: [
    '.devin/mcp_config.json',
    '.devin/mcp_config.local.json',
    '.cursor/mcp.json',
    '.mcp.json',
  ],
};

const HOME_CONFIGS: Record<EditorKind, readonly string[]> = {
  vscode: ['.copilot/mcp-config.json'],
  cursor: ['.cursor/mcp.json'],
  devin: ['.config/devin/mcp_config.json', '.claude.json'],
};

export function configFiles(p: ConfigPlaces): string[] {
  return [
    ...p.roots.flatMap((r) =>
      WORKSPACE_CONFIGS[p.editor].map((f) => path.join(r, f)),
    ),
    ...HOME_CONFIGS[p.editor].map((f) => path.join(p.home, f)),
    ...(p.editor === 'vscode' ? [path.join(p.userDir, 'mcp.json')] : []),
  ];
}

// stripJsonc removes comments and trailing commas, which editors allow in
// their configuration files.
export function stripJsonc(text: string): string {
  return text
    .replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '$1')
    .replace(/("(?:\\.|[^"\\])*")|,(?=\s*[}\]])/g, '$1');
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isNullify(name: string, server: unknown): boolean {
  if (!isObj(server) || server['disabled'] === true) {
    return false;
  }
  if (name.toLowerCase() === MCP_SERVER_NAME) {
    return true;
  }
  const command = server['command'];
  const args = server['args'];
  return (
    typeof command === 'string' &&
    /^nullify(?:\.exe)?$/i.test(command.split(/[\\/]/).pop() ?? '') &&
    Array.isArray(args) &&
    args[0] === 'mcp'
  );
}

// hasNullifyServer reports whether an MCP configuration has an enabled
// Nullify server. A file that does not parse starts no server.
export function hasNullifyServer(text: string): boolean {
  let data: unknown;
  try {
    data = JSON.parse(stripJsonc(text));
  } catch {
    return false;
  }
  if (!isObj(data)) {
    return false;
  }
  return ['servers', 'mcpServers'].some((key) => {
    const servers = (data as Obj)[key];
    return (
      isObj(servers) &&
      Object.entries(servers).some(([name, s]) => isNullify(name, s))
    );
  });
}
