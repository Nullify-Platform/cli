import { readFile } from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';

import { editorKind } from './editor';
import {
  configFiles,
  hasNullifyServer,
  MCP_PROVIDER_ID,
  MCP_SERVER_NAME,
  serverArgs,
  WORKSPACE_CONFIGS,
} from './mcp';
import { binaryPath, type Services } from './services';

// Offers the local Nullify MCP server to the editor's own agent: through the
// MCP server definition provider API (VS Code 1.101 and later), or through
// Cursor's extension API. Both are newer than the oldest editor that the
// extension supports, so it looks for them at run time.

interface StdioDefinition {
  cwd?: vscode.Uri;
}

interface McpApi {
  readonly McpStdioServerDefinition?: new (
    label: string,
    command: string,
    args: string[],
    env: Record<string, string>,
    version: string,
  ) => StdioDefinition;
  readonly lm?: {
    registerMcpServerDefinitionProvider?(
      id: string,
      provider: {
        onDidChangeMcpServerDefinitions: vscode.Event<void>;
        provideMcpServerDefinitions(): Promise<StdioDefinition[]>;
      },
    ): vscode.Disposable;
  };
  readonly cursor?: {
    mcp?: {
      registerServer?(config: {
        name: string;
        server: {
          command: string;
          args: string[];
          env: Record<string, string>;
        };
      }): void;
      unregisterServer?(name: string): void;
    };
  };
}

interface Server {
  readonly command: string;
  readonly args: string[];
  readonly root: string | undefined;
}

export class McpOffer implements vscode.Disposable {
  private readonly changed = new vscode.EventEmitter<void>();
  private readonly api = vscode as unknown as McpApi;
  private readonly editor = editorKind(
    vscode.env.appName,
    vscode.env.uriScheme,
  );
  private registered = '';
  private syncing: Promise<void> = Promise.resolve();

  constructor(
    private readonly s: Services,
    private readonly userDir: string,
    private readonly version: string,
  ) {}

  register(context: vscode.ExtensionContext): void {
    const Definition = this.api.McpStdioServerDefinition;
    const cursor = this.api.cursor?.mcp;
    if (!cursor?.registerServer && Definition) {
      const provider = this.api.lm?.registerMcpServerDefinitionProvider?.(
        MCP_PROVIDER_ID,
        {
          onDidChangeMcpServerDefinitions: this.changed.event,
          provideMcpServerDefinitions: async () => {
            const server = await this.server();
            if (!server) {
              return [];
            }
            const def = new Definition(
              'Nullify',
              server.command,
              server.args,
              {},
              `${this.version} ${this.s.account.host}`,
            );
            if (server.root) {
              def.cwd = vscode.Uri.file(server.root);
            }
            return [def];
          },
        },
      );
      if (provider) {
        context.subscriptions.push(provider);
      }
    }

    const watcher = vscode.workspace.createFileSystemWatcher(
      `**/{${WORKSPACE_CONFIGS[this.editor].join(',')}}`,
    );
    const update = (): void => this.refresh();
    context.subscriptions.push(
      watcher,
      watcher.onDidCreate(update),
      watcher.onDidChange(update),
      watcher.onDidDelete(update),
      this.s.onDidChangeAccount(update),
      vscode.workspace.onDidGrantWorkspaceTrust(update),
      vscode.workspace.onDidChangeWorkspaceFolders(update),
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (e.affectsConfiguration('nullify.binaryPath')) {
          update();
        }
      }),
    );
    update();
  }

  dispose(): void {
    if (this.registered) {
      this.api.cursor?.mcp?.unregisterServer?.(MCP_SERVER_NAME);
    }
    this.changed.dispose();
  }

  refresh(): void {
    this.changed.fire();
    this.syncing = this.syncing
      .then(() => this.syncCursor())
      .catch((err) => this.s.log(`MCP server: ${String(err)}`));
  }

  private async syncCursor(): Promise<void> {
    const cursor = this.api.cursor?.mcp;
    if (!cursor?.registerServer) {
      return;
    }
    const server = await this.server();
    const { host, org } = this.s.account;
    const next = server ? JSON.stringify({ server, host, org }) : '';
    if (next === this.registered) {
      return;
    }
    if (this.registered) {
      cursor.unregisterServer?.(MCP_SERVER_NAME);
    }
    this.registered = next;
    if (server) {
      cursor.registerServer({
        name: MCP_SERVER_NAME,
        server: { command: server.command, args: server.args, env: {} },
      });
    }
  }

  // server is the server to offer, or undefined when it could not start
  // (untrusted, signed out, no CLI) or the user already configured one.
  private async server(): Promise<Server | undefined> {
    const command = binaryPath();
    if (!vscode.workspace.isTrusted || !this.s.account.signedIn || !command) {
      return undefined;
    }
    await this.s.workspaces.ready();
    const repo = this.s.workspaces.repos().find((r) => r.ownerRepo !== '');
    const roots = [
      ...new Set([
        ...(vscode.workspace.workspaceFolders ?? []).map((f) => f.uri.fsPath),
        ...this.s.workspaces.repos().map((r) => r.root),
      ]),
    ];
    const files = configFiles({
      editor: this.editor,
      roots,
      home: os.homedir(),
      userDir: this.userDir,
    });
    for (const file of files) {
      const text = await readFile(file, 'utf8').catch(() => '');
      if (text && hasNullifyServer(text)) {
        this.s.log(
          `The Nullify MCP server is already set up in ${file}, so the extension does not add another.`,
        );
        return undefined;
      }
    }
    return {
      command,
      args: serverArgs(repo?.ownerRepo ?? ''),
      root: repo?.root ?? roots[0],
    };
  }
}

// userDataDir is the folder that holds the active profile's mcp.json.
export function userDataDir(globalStorage: vscode.Uri): string {
  return path.resolve(globalStorage.fsPath, '..', '..');
}
