import * as path from 'path';
import * as vscode from 'vscode';

import {
  defaultLockDir,
  newToken,
  PROTOCOL_VERSION,
  removeLock,
  sweepStaleLocks,
  writeLock,
} from './bridge/lockfile';
import {
  BridgeError,
  BridgeServer,
  ErrorCode,
  isInsideFolders,
  type BridgeHost,
  type DiffOutcome,
  type EditorContext,
  type FileDiagnostics,
  type OpenDiffParams,
} from './bridge/server';
import type { DiffReviewer } from './diff-ui';
import { config, Services } from './services';
import { safeLine, truncate, truncateUtf8 } from './text';

// Bridge runs the editor side of the Nullify IDE bridge: a 127.0.0.1
// WebSocket server and its lock file, so the terminal chat can read the
// selection and diagnostics and show proposed edits as diffs here.

const MAX_SELECTION_BYTES = 16 * 1024;
const MAX_DIAG_FILES = 200;
const MAX_DIAGS = 1000;
const MAX_MESSAGE_BYTES = 2048;

const SEVERITY: Record<
  vscode.DiagnosticSeverity,
  FileDiagnostics['diagnostics'][number]['severity']
> = {
  [vscode.DiagnosticSeverity.Error]: 'error',
  [vscode.DiagnosticSeverity.Warning]: 'warning',
  [vscode.DiagnosticSeverity.Information]: 'information',
  [vscode.DiagnosticSeverity.Hint]: 'hint',
};

function cleanFolder(p: string): string {
  const resolved = path.resolve(p);
  return resolved.length > 1 && resolved.endsWith(path.sep)
    ? resolved.slice(0, -1)
    : resolved;
}

function toRange(r: vscode.Range): {
  start: { line: number; character: number };
  end: { line: number; character: number };
} {
  return {
    start: { line: r.start.line, character: r.start.character },
    end: { line: r.end.line, character: r.end.character },
  };
}

class EditorHost implements BridgeHost {
  constructor(
    private readonly diffs: DiffReviewer,
    private readonly extensionVersion: string,
  ) {}

  info(): { ideName: string; ideVersion: string; extensionVersion: string } {
    return {
      ideName: vscode.env.appName,
      ideVersion: vscode.version,
      extensionVersion: this.extensionVersion,
    };
  }

  workspaceFolders(): readonly string[] {
    return (vscode.workspace.workspaceFolders ?? [])
      .filter((f) => f.uri.scheme === 'file')
      .map((f) => cleanFolder(f.uri.fsPath));
  }

  getContext(): EditorContext {
    const folders = this.workspaceFolders();
    const editor = vscode.window.activeTextEditor;
    const doc = editor?.document;
    if (
      !editor ||
      !doc ||
      doc.uri.scheme !== 'file' ||
      !isInsideFolders(doc.uri.fsPath, folders)
    ) {
      return { activeFile: null, selection: null, workspaceFolders: folders };
    }
    const sel = editor.selection;
    let selection: EditorContext['selection'] = null;
    if (!sel.isEmpty) {
      const cut = truncateUtf8(doc.getText(sel), MAX_SELECTION_BYTES);
      selection = {
        path: doc.uri.fsPath,
        range: toRange(sel),
        text: cut.text,
        ...(cut.truncated ? { truncated: true } : {}),
      };
    }
    return {
      activeFile: {
        path: doc.uri.fsPath,
        languageId: doc.languageId,
        dirty: doc.isDirty,
      },
      selection,
      workspaceFolders: folders,
    };
  }

  getDiagnostics(paths: readonly string[]): {
    files: FileDiagnostics[];
    truncated: boolean;
  } {
    const folders = this.workspaceFolders();
    const wanted = new Set(paths.map((p) => path.resolve(p)));
    const open = new Set(
      vscode.workspace.textDocuments.map((d) => d.uri.toString()),
    );
    let truncated = false;
    let total = 0;
    const files: FileDiagnostics[] = [];
    for (const [uri, diags] of vscode.languages.getDiagnostics()) {
      if (
        uri.scheme !== 'file' ||
        diags.length === 0 ||
        !isInsideFolders(uri.fsPath, folders)
      ) {
        continue;
      }
      if (
        wanted.size > 0
          ? !wanted.has(path.resolve(uri.fsPath))
          : !open.has(uri.toString())
      ) {
        continue;
      }
      if (files.length >= MAX_DIAG_FILES || total >= MAX_DIAGS) {
        truncated = true;
        break;
      }
      const room = MAX_DIAGS - total;
      if (diags.length > room) {
        truncated = true;
      }
      const list = diags.slice(0, room).map((d) => {
        const msg = truncateUtf8(d.message, MAX_MESSAGE_BYTES);
        if (msg.truncated) {
          truncated = true;
        }
        const code = typeof d.code === 'object' ? d.code.value : d.code;
        return {
          range: toRange(d.range),
          severity: SEVERITY[d.severity],
          message: msg.text,
          ...(d.source ? { source: truncate(d.source, 100) } : {}),
          ...(code !== undefined ? { code: truncate(String(code), 200) } : {}),
        };
      });
      total += list.length;
      files.push({ path: uri.fsPath, diagnostics: list });
    }
    return { files, truncated };
  }

  hasOpenDiff(filePath: string): boolean {
    return this.diffs.hasPath(filePath);
  }

  async openDiff(p: OpenDiffParams): Promise<DiffOutcome> {
    const id = `cli-${p.diffId}`;
    if (this.diffs.has(id)) {
      throw new BridgeError(
        ErrorCode.busy,
        'A diff with this id is already open',
      );
    }
    const file = vscode.workspace.asRelativePath(p.path, true);
    const label = truncate(safeLine(p.title), 80);
    const decision = await this.diffs.open({
      id,
      filePath: p.path,
      original: p.originalContent ?? '',
      proposed: p.proposedContent,
      title: `Nullify: ${file}${label ? ` (${label})` : ''}, accept or reject`,
    });
    switch (decision.kind) {
      case 'accepted':
        return { outcome: 'accepted', content: decision.content };
      case 'rejected':
        return { outcome: 'rejected' };
      case 'closed':
        throw new BridgeError(
          ErrorCode.cancelled,
          'The diff was closed without a choice',
        );
    }
  }

  closeDiff(diffId: string): boolean {
    return this.diffs.close(`cli-${diffId}`);
  }

  async openFile(
    filePath: string,
    line?: number,
    character?: number,
  ): Promise<void> {
    let doc: vscode.TextDocument;
    try {
      doc = await vscode.workspace.openTextDocument(filePath);
    } catch {
      throw new BridgeError(ErrorCode.notFound, 'No such file');
    }
    const l = Math.min(line ?? 0, Math.max(0, doc.lineCount - 1));
    const c = Math.min(character ?? 0, doc.lineAt(l).range.end.character);
    const pos = new vscode.Position(l, c);
    await vscode.window.showTextDocument(doc, {
      selection: new vscode.Range(pos, pos),
      preview: false,
    });
  }
}

export class Bridge implements vscode.Disposable {
  private server: BridgeServer | undefined;
  private port = 0;
  private token = '';
  private readonly lockDir = defaultLockDir();
  private readonly subs: vscode.Disposable[] = [];
  private readonly host: EditorHost;
  private queue: Promise<void> = Promise.resolve();

  constructor(
    private readonly s: Services,
    diffs: DiffReviewer,
    private readonly extensionVersion: string,
  ) {
    this.host = new EditorHost(diffs, extensionVersion);
    this.subs.push(
      vscode.window.onDidChangeTextEditorSelection(() =>
        this.server?.selectionChanged(),
      ),
      vscode.window.onDidChangeActiveTextEditor(() =>
        this.server?.selectionChanged(),
      ),
      vscode.workspace.onDidChangeWorkspaceFolders(
        () => void this.serial(() => this.writeLockFile()),
      ),
      vscode.workspace.onDidGrantWorkspaceTrust(() => void this.sync()),
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (e.affectsConfiguration('nullify.bridge')) {
          void this.sync();
        }
      }),
    );
  }

  running(): boolean {
    return this.server !== undefined;
  }

  dispose(): void {
    for (const d of this.subs) {
      d.dispose();
    }
    void this.stop();
  }

  // serial runs start, stop and lock file writes one at a time, so two
  // events can never start two servers or leave a lock file behind a
  // stopped server.
  private serial(fn: () => Promise<void>): Promise<void> {
    const next = this.queue.then(fn).catch((err: unknown) => {
      this.s.log(`bridge: ${String(err)}`);
    });
    this.queue = next;
    return next;
  }

  // sync starts the bridge when it is enabled in a trusted workspace, and
  // stops it otherwise.
  sync(): Promise<void> {
    return this.serial(async () => {
      const want =
        config().get<boolean>('bridge') !== false && vscode.workspace.isTrusted;
      if (want && !this.server) {
        await this.start();
      } else if (!want && this.server) {
        await this.stopNow();
      }
    });
  }

  stop(): Promise<void> {
    return this.serial(() => this.stopNow());
  }

  private async start(): Promise<void> {
    try {
      await sweepStaleLocks(this.lockDir);
      this.token = newToken();
      const server = new BridgeServer(this.host, this.token, (l) =>
        this.s.log(l),
      );
      this.port = await server.start();
      this.server = server;
      await this.writeLockFile();
      this.s.log(`bridge: listening on 127.0.0.1:${this.port}`);
    } catch (err) {
      this.s.log(`bridge: could not start: ${String(err)}`);
      await this.stopNow();
    }
  }

  private async writeLockFile(): Promise<void> {
    if (!this.server) {
      return;
    }
    await writeLock(this.lockDir, {
      protocolVersion: PROTOCOL_VERSION,
      pid: process.pid,
      ideName: vscode.env.appName,
      ideVersion: vscode.version,
      extensionVersion: this.extensionVersion,
      transport: 'ws',
      port: this.port,
      authToken: this.token,
      workspaceFolders: this.host.workspaceFolders(),
    });
  }

  private async stopNow(): Promise<void> {
    const server = this.server;
    const port = this.port;
    this.server = undefined;
    this.port = 0;
    this.token = '';
    if (port) {
      await removeLock(this.lockDir, port).catch((err) =>
        this.s.log(`bridge: could not remove the lock file: ${String(err)}`),
      );
    }
    await server?.stop();
  }
}
