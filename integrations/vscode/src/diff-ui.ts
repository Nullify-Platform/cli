import * as path from 'path';
import * as vscode from 'vscode';

// DiffReviewer shows a proposed change as a diff editor: the left side is
// read-only, the right side is an editable in-memory copy. Accept and Reject
// buttons in the editor title settle the review. Closing the tab without a
// choice settles it as "closed". It never writes a workspace file.

export const ORIGINAL_SCHEME = 'nullify-original';
export const PROPOSED_SCHEME = 'nullify-proposed';
const MAX_OPEN_DIFFS = 16;

export type DiffDecision =
  | { readonly kind: 'accepted'; readonly content: string }
  | { readonly kind: 'rejected' }
  | { readonly kind: 'closed' };

interface Pending {
  readonly id: string;
  readonly filePath: string;
  readonly left: vscode.Uri;
  readonly right: vscode.Uri;
  readonly resolve: (d: DiffDecision) => void;
}

class MemoryFs implements vscode.FileSystemProvider {
  private readonly files = new Map<
    string,
    { data: Uint8Array; mtime: number }
  >();
  private readonly emitter = new vscode.EventEmitter<
    vscode.FileChangeEvent[]
  >();
  readonly onDidChangeFile = this.emitter.event;

  set(uri: vscode.Uri, text: string): void {
    this.files.set(uri.path, {
      data: Buffer.from(text, 'utf8'),
      mtime: Date.now(),
    });
  }

  drop(uri: vscode.Uri): void {
    this.files.delete(uri.path);
  }

  watch(): vscode.Disposable {
    return new vscode.Disposable(() => undefined);
  }

  stat(uri: vscode.Uri): vscode.FileStat {
    const f = this.files.get(uri.path);
    if (!f) {
      throw vscode.FileSystemError.FileNotFound(uri);
    }
    return {
      type: vscode.FileType.File,
      ctime: f.mtime,
      mtime: f.mtime,
      size: f.data.length,
    };
  }

  readDirectory(): [string, vscode.FileType][] {
    return [];
  }

  createDirectory(uri: vscode.Uri): void {
    throw vscode.FileSystemError.NoPermissions(uri);
  }

  readFile(uri: vscode.Uri): Uint8Array {
    const f = this.files.get(uri.path);
    if (!f) {
      throw vscode.FileSystemError.FileNotFound(uri);
    }
    return f.data;
  }

  writeFile(uri: vscode.Uri, content: Uint8Array): void {
    if (!this.files.has(uri.path)) {
      throw vscode.FileSystemError.NoPermissions(uri);
    }
    this.files.set(uri.path, { data: content, mtime: Date.now() });
    this.emitter.fire([{ type: vscode.FileChangeType.Changed, uri }]);
  }

  delete(uri: vscode.Uri): void {
    throw vscode.FileSystemError.NoPermissions(uri);
  }

  rename(uri: vscode.Uri): void {
    throw vscode.FileSystemError.NoPermissions(uri);
  }
}

export class DiffReviewer implements vscode.Disposable {
  private readonly originals = new MemoryFs();
  private readonly proposals = new MemoryFs();
  private readonly pending = new Map<string, Pending>();
  private readonly disposables: vscode.Disposable[] = [];

  constructor() {
    this.disposables.push(
      vscode.workspace.registerFileSystemProvider(
        ORIGINAL_SCHEME,
        this.originals,
        {
          isCaseSensitive: true,
          isReadonly: true,
        },
      ),
      vscode.workspace.registerFileSystemProvider(
        PROPOSED_SCHEME,
        this.proposals,
        {
          isCaseSensitive: true,
        },
      ),
      vscode.window.tabGroups.onDidChangeTabs((e) => {
        for (const tab of e.closed) {
          const input = tab.input;
          if (
            input instanceof vscode.TabInputTextDiff &&
            input.modified.scheme === PROPOSED_SCHEME
          ) {
            const p = this.byRight(input.modified);
            if (p) {
              this.settle(p, { kind: 'closed' });
            }
          }
        }
      }),
    );
  }

  dispose(): void {
    for (const p of [...this.pending.values()]) {
      this.settle(p, { kind: 'closed' });
    }
    for (const d of this.disposables) {
      d.dispose();
    }
  }

  has(id: string): boolean {
    return this.pending.has(id);
  }

  hasPath(filePath: string): boolean {
    return [...this.pending.values()].some((p) => p.filePath === filePath);
  }

  // open shows the diff and resolves when the user decides or closes it.
  async open(opts: {
    id: string;
    filePath: string;
    original: string;
    proposed: string;
    title: string;
  }): Promise<DiffDecision> {
    if (this.pending.has(opts.id) || this.pending.size >= MAX_OPEN_DIFFS) {
      throw new Error('too many open Nullify diffs');
    }
    const rel =
      vscode.workspace.asRelativePath(opts.filePath, false) ||
      path.basename(opts.filePath) ||
      'file';
    const seg = encodeURIComponent(opts.id);
    const left = vscode.Uri.from({
      scheme: ORIGINAL_SCHEME,
      path: `/${seg}/${rel}`,
    });
    const right = vscode.Uri.from({
      scheme: PROPOSED_SCHEME,
      path: `/${seg}/${rel}`,
    });
    this.originals.set(left, opts.original);
    this.proposals.set(right, opts.proposed);

    const decision = new Promise<DiffDecision>((resolve) => {
      this.pending.set(opts.id, {
        id: opts.id,
        filePath: opts.filePath,
        left,
        right,
        resolve,
      });
    });
    try {
      await vscode.commands.executeCommand(
        'vscode.diff',
        left,
        right,
        opts.title,
        {
          preview: false,
        },
      );
    } catch (err) {
      const p = this.pending.get(opts.id);
      if (p) {
        this.settle(p, { kind: 'closed' });
      }
      throw err;
    }
    return decision;
  }

  // close settles a pending diff as closed and closes its tab.
  close(id: string): boolean {
    const p = this.pending.get(id);
    if (!p) {
      return false;
    }
    this.settle(p, { kind: 'closed' });
    return true;
  }

  // decide settles the diff shown in the active editor (or the given uri).
  async decide(accept: boolean, uri?: vscode.Uri): Promise<void> {
    const target = uri ?? vscode.window.activeTextEditor?.document.uri;
    const p = target
      ? (this.byRight(target) ?? this.byLeft(target))
      : undefined;
    if (!p) {
      void vscode.window.showInformationMessage(
        'Nullify: no proposed change is open here.',
      );
      return;
    }
    if (!accept) {
      this.settle(p, { kind: 'rejected' });
      return;
    }
    const doc = vscode.workspace.textDocuments.find(
      (d) => d.uri.toString() === p.right.toString(),
    );
    const content = doc
      ? doc.getText()
      : Buffer.from(this.proposals.readFile(p.right)).toString('utf8');
    if (doc?.isDirty) {
      await doc.save();
    }
    this.settle(p, { kind: 'accepted', content });
  }

  private byRight(uri: vscode.Uri): Pending | undefined {
    return [...this.pending.values()].find(
      (p) => p.right.toString() === uri.toString(),
    );
  }

  private byLeft(uri: vscode.Uri): Pending | undefined {
    return [...this.pending.values()].find(
      (p) => p.left.toString() === uri.toString(),
    );
  }

  private settle(p: Pending, d: DiffDecision): void {
    if (!this.pending.delete(p.id)) {
      return;
    }
    p.resolve(d);
    void this.closeTabs(p).finally(() => {
      this.originals.drop(p.left);
      this.proposals.drop(p.right);
    });
  }

  private async closeTabs(p: Pending): Promise<void> {
    const tabs = vscode.window.tabGroups.all
      .flatMap((g) => g.tabs)
      .filter(
        (t) =>
          t.input instanceof vscode.TabInputTextDiff &&
          t.input.modified.toString() === p.right.toString(),
      );
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.toString() === p.right.toString() && doc.isDirty) {
        await doc.save();
      }
    }
    if (tabs.length > 0) {
      await vscode.window.tabGroups.close(tabs, true);
    }
  }
}
