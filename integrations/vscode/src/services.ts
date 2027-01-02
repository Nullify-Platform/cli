import * as os from 'os';
import * as vscode from 'vscode';

import { SIGNED_OUT, type Account } from './account';
import { Cli, describeError, flag, resolveExecutable } from './cli';
import { parseFindingsList } from './findings';
import { defaultRegistry, type Registry } from './registry';
import { FindingsStore } from './store';
import { WorkspaceMap, type WorkspaceRepo } from './workspace';

// Services holds what every part of the extension shares: the CLI, the
// output channel, the workspace map, the findings cache and the account.

export const FINDINGS_TIMEOUT_MS = 90_000;

export function config(): vscode.WorkspaceConfiguration {
  return vscode.workspace.getConfiguration('nullify');
}

// binaryPath is the absolute path of the CLI, or undefined when it is not
// installed. The setting is read only from user settings: a workspace
// cannot change which program runs.
export function binaryPath(): string | undefined {
  return resolveExecutable(
    config().inspect<string>('binaryPath')?.globalValue ?? '',
  );
}

export class Services implements vscode.Disposable {
  readonly output = vscode.window.createOutputChannel('Nullify');
  readonly cli = new Cli(binaryPath);
  readonly registry: Registry = defaultRegistry();
  readonly workspaces: WorkspaceMap;
  readonly store: FindingsStore;
  private currentAccount: Account = SIGNED_OUT;
  private checked = false;
  private readonly accountEmitter = new vscode.EventEmitter<Account>();
  readonly onDidChangeAccount = this.accountEmitter.event;

  constructor() {
    this.workspaces = new WorkspaceMap(
      undefined,
      () =>
        vscode.workspace.isTrusted
          ? (vscode.workspace.workspaceFolders ?? [])
          : [],
      (ownerRepo, root) => {
        this.registry.recordRepo(ownerRepo, root).catch((err) => {
          this.log(
            `could not record the repository in the registry: ${String(err)}`,
          );
        });
      },
    );
    this.store = new FindingsStore(async (repo, root, signal) => {
      const limit = Math.min(
        Math.max(config().get<number>('findingsLimit') ?? 500, 1),
        2000,
      );
      const data = await this.cli.json(
        [
          'findings',
          'list',
          flag('status', 'open'),
          flag('repo', repo),
          flag('limit', String(limit)),
          '-o',
          'json',
        ],
        { cwd: root, signal, timeoutMs: FINDINGS_TIMEOUT_MS },
      );
      return parseFindingsList(data);
    });
  }

  dispose(): void {
    this.output.dispose();
    this.accountEmitter.dispose();
  }

  get account(): Account {
    return this.currentAccount;
  }

  // accountChecked is false until the CLI has answered for the first time.
  get accountChecked(): boolean {
    return this.checked;
  }

  setAccount(a: Account): void {
    const changed =
      !this.checked ||
      a.signedIn !== this.currentAccount.signedIn ||
      a.host !== this.currentAccount.host ||
      a.org !== this.currentAccount.org;
    this.currentAccount = a;
    this.checked = true;
    if (changed) {
      this.store.forget();
      void vscode.commands.executeCommand(
        'setContext',
        'nullify.signedIn',
        a.signedIn,
      );
      this.accountEmitter.fire(a);
    }
  }

  enabled(): boolean {
    return config().get<boolean>('enable') !== false;
  }

  log(line: string): void {
    this.output.appendLine(`[${new Date().toISOString()}] ${line}`);
  }

  // cwdFor is the folder the CLI runs in: the repository root in a trusted
  // workspace, otherwise the home folder, so an untrusted repository never
  // becomes the CLI's working folder.
  cwdFor(repo: WorkspaceRepo | undefined): string {
    return vscode.workspace.isTrusted && repo ? repo.root : os.homedir();
  }

  // repoFor returns the repository of a document, once the workspace map is
  // ready.
  async repoFor(uri: vscode.Uri): Promise<WorkspaceRepo | undefined> {
    if (uri.scheme !== 'file' || !vscode.workspace.isTrusted) {
      return undefined;
    }
    await this.workspaces.ready();
    return this.workspaces.resolve(uri);
  }

  // activeRepo is the repository of the active editor, or the first open
  // repository with a remote.
  async activeRepo(): Promise<WorkspaceRepo | undefined> {
    const uri = vscode.window.activeTextEditor?.document.uri;
    const fromEditor = uri ? await this.repoFor(uri) : undefined;
    if (fromEditor?.ownerRepo) {
      return fromEditor;
    }
    await this.workspaces.ready();
    return this.workspaces.repos().find((r) => r.ownerRepo !== '');
  }

  showError(prefix: string, err: unknown): void {
    const message = describeError(err);
    this.log(`${prefix}: ${message}`);
    void vscode.window.showErrorMessage(`Nullify: ${prefix}. ${message}`);
  }
}
