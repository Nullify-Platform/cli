import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';

import { CliError } from './cli';
import { binaryPath, Services } from './services';
import { selectionPaste } from './paste';

// The Nullify chat runs as `nullify chat` in an integrated terminal. The
// terminal runs the CLI directly (no shell), so text the extension sends to
// it only ever reaches the chat's input. A selection is sent as a bracketed
// paste, which the chat keeps in its input box without sending it.

const STARTUP_MS = 3000;

export class Chat implements vscode.Disposable {
  private terminal: vscode.Terminal | undefined;
  private createdAt = 0;
  private ideFlag: Promise<boolean> | undefined;
  private readonly sub: vscode.Disposable;

  constructor(
    private readonly s: Services,
    private readonly bridgeRunning: () => boolean,
  ) {
    this.sub = vscode.window.onDidCloseTerminal((t) => {
      if (t === this.terminal) {
        this.terminal = undefined;
      }
    });
  }

  dispose(): void {
    this.sub.dispose();
  }

  // open shows the chat terminal, starting it when it is not running. A
  // prompt is passed as one argument after "--"; callers confirm it with the
  // user first.
  async open(prompt?: string): Promise<vscode.Terminal | undefined> {
    if (
      this.terminal &&
      this.terminal.exitStatus === undefined &&
      prompt === undefined
    ) {
      this.terminal.show();
      return this.terminal;
    }
    const args = ['chat'];
    if (this.bridgeRunning() && (await this.supportsIde())) {
      args.push('--ide');
    }
    if (prompt) {
      args.push('--', prompt);
    }
    const binary = binaryPath();
    if (binary === undefined) {
      this.s.showError('could not start the chat', new CliError('missing', ''));
      return undefined;
    }
    const repo = await this.s.activeRepo();
    const folder = vscode.workspace.isTrusted
      ? vscode.workspace.workspaceFolders?.[0]?.uri.fsPath
      : undefined;
    const cwd = repo?.root ?? folder ?? os.homedir();
    this.terminal = vscode.window.createTerminal({
      name: 'Nullify',
      shellPath: binary,
      shellArgs: args,
      cwd,
      iconPath: new vscode.ThemeIcon('shield'),
    });
    this.createdAt = Date.now();
    this.terminal.show();
    return this.terminal;
  }

  async addSelection(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (!editor || editor.selection.isEmpty) {
      void vscode.window.showInformationMessage(
        'Nullify: select some code first.',
      );
      return;
    }
    const doc = editor.document;
    const sel = editor.selection;
    const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
    const rel = folder
      ? path.relative(folder.uri.fsPath, doc.uri.fsPath)
      : path.basename(doc.uri.fsPath);
    const endLine =
      sel.end.character === 0 && sel.end.line > sel.start.line
        ? sel.end.line
        : sel.end.line + 1;
    const paste = selectionPaste(
      rel,
      sel.start.line + 1,
      endLine,
      doc.getText(sel),
    );

    const terminal = await this.open();
    if (!terminal) {
      return;
    }
    const wait = this.createdAt + STARTUP_MS - Date.now();
    if (wait > 0) {
      await new Promise((r) => setTimeout(r, wait));
    }
    if (terminal.exitStatus !== undefined || terminal !== this.terminal) {
      return;
    }
    terminal.sendText(paste, false);
    terminal.show();
  }

  // supportsIde reports whether this CLI has the --ide flag, which connects
  // the chat to the editor bridge at start.
  private supportsIde(): Promise<boolean> {
    this.ideFlag ??= this.s.cli
      .run(['chat', '--help'], { timeoutMs: 10_000 })
      .then((out) => /--ide\b/.test(out))
      .catch(() => false);
    return this.ideFlag;
  }
}
