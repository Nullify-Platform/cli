import { execFile } from 'child_process';
import * as path from 'path';
import * as vscode from 'vscode';

import { CliError, describeError, flag } from './cli';
import type { PackageExceptions } from './exceptions-ui';
import type { NullifyFinding } from './findings';
import { changedDependencies, manifestKind, parseManifest } from './manifests';
import { checkDependencies } from './packagecheck';
import type { PackageVerdict } from './packages';
import {
  DIAGNOSTIC_SOURCE,
  findingHover,
  findingMessage,
  parseSecretHits,
  priorityLevel,
  type Level,
} from './presentation';
import { Services, config } from './services';
import type { WorkspaceRepo } from './workspace';

// Diagnostics shows three kinds of Nullify results as squiggles and in the
// Problems panel: local secrets in the buffer, the repository's findings and
// package checks on changed manifest lines.
// Every run for a document is cancelled when the document changes.

const DEBOUNCE_MS = 400;
const MAX_SCAN_BYTES = 2_000_000;
const SECRETS_TIMEOUT_MS = 30_000;
const GIT_TIMEOUT_MS = 5_000;

export const FINDING_CODE_PREFIX = 'nullify:';

export function toSeverity(level: Level): vscode.DiagnosticSeverity {
  return [
    vscode.DiagnosticSeverity.Error,
    vscode.DiagnosticSeverity.Warning,
    vscode.DiagnosticSeverity.Information,
    vscode.DiagnosticSeverity.Hint,
  ][level] as vscode.DiagnosticSeverity;
}

function clampLine(doc: vscode.TextDocument, line: number): number {
  return Math.min(Math.max(0, line), Math.max(0, doc.lineCount - 1));
}

// lineRange spans 1-based lines start..end, whole lines.
export function lineRange(
  doc: vscode.TextDocument,
  start: number,
  end: number = start,
): vscode.Range {
  const s = clampLine(doc, start - 1);
  const e = clampLine(doc, Math.max(start, end) - 1);
  return new vscode.Range(
    s,
    doc.lineAt(s).firstNonWhitespaceCharacterIndex,
    e,
    doc.lineAt(e).range.end.character,
  );
}

export class Diagnostics implements vscode.Disposable {
  readonly secrets =
    vscode.languages.createDiagnosticCollection('nullify-secrets');
  readonly findings =
    vscode.languages.createDiagnosticCollection('nullify-findings');
  readonly packages =
    vscode.languages.createDiagnosticCollection('nullify-packages');
  private readonly scanned = new vscode.EventEmitter<void>();
  // onDidScan fires when the secrets or packages shown on a file change.
  readonly onDidScan = this.scanned.event;
  private readonly running = new Map<string, AbortController>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly verdictsByUri = new Map<string, readonly PackageVerdict[]>();

  constructor(
    private readonly s: Services,
    private readonly exceptions: PackageExceptions,
  ) {}

  dispose(): void {
    for (const t of this.timers.values()) {
      clearTimeout(t);
    }
    for (const a of this.running.values()) {
      a.abort();
    }
    this.secrets.dispose();
    this.findings.dispose();
    this.packages.dispose();
    this.scanned.dispose();
  }

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.workspace.onDidSaveTextDocument((doc) => this.schedule(doc, 0)),
      vscode.workspace.onDidOpenTextDocument((doc) => {
        this.schedule(doc, 0);
        void this.showFindings(doc);
      }),
      vscode.workspace.onDidChangeTextDocument((e) => {
        if (e.contentChanges.length === 0) {
          return;
        }
        this.cancel(e.document.uri);
        if (this.packages.has(e.document.uri)) {
          this.packages.delete(e.document.uri);
          this.scanned.fire();
        }
        if (config().get<boolean>('scanOnType')) {
          this.schedule(e.document, DEBOUNCE_MS);
        }
      }),
      vscode.workspace.onDidCloseTextDocument((doc) => {
        this.cancel(doc.uri);
        this.secrets.delete(doc.uri);
        this.packages.delete(doc.uri);
        this.findings.delete(doc.uri);
        this.verdictsByUri.delete(doc.uri.toString());
        this.scanned.fire();
      }),
      this.s.store.onChange(() => this.refreshFindings()),
      vscode.languages.registerHoverProvider(
        { scheme: 'file' },
        { provideHover: (d, p) => this.hover(d, p) },
      ),
    );
    for (const doc of vscode.workspace.textDocuments) {
      this.schedule(doc, 0);
      void this.showFindings(doc);
    }
  }

  clearAll(): void {
    this.findings.clear();
    this.packages.clear();
    this.scanned.fire();
  }

  // shownAt reports whether a secret or package problem is on a 0-based line.
  shownAt(uri: vscode.Uri, line: number): boolean {
    return [this.secrets, this.packages].some((c) =>
      (c.get(uri) ?? []).some(
        (d) =>
          d.severity === vscode.DiagnosticSeverity.Error &&
          d.range.start.line <= line &&
          d.range.end.line >= line,
      ),
    );
  }

  verdictsFor(uri: vscode.Uri): readonly PackageVerdict[] {
    return this.verdictsByUri.get(uri.toString()) ?? [];
  }

  // schedule runs the secrets scan and the package check after delay ms.
  schedule(doc: vscode.TextDocument, delay: number): void {
    if (!this.s.enabled() || doc.uri.scheme !== 'file') {
      return;
    }
    const key = doc.uri.toString();
    const t = this.timers.get(key);
    if (t) {
      clearTimeout(t);
    }
    this.timers.set(
      key,
      setTimeout(() => {
        this.timers.delete(key);
        void this.run(doc);
      }, delay),
    );
  }

  async run(doc: vscode.TextDocument): Promise<void> {
    this.cancel(doc.uri);
    const abort = new AbortController();
    this.running.set(doc.uri.toString(), abort);
    try {
      await Promise.all([
        this.scanSecrets(doc, abort.signal),
        this.checkPackages(doc, abort.signal),
      ]);
    } finally {
      if (this.running.get(doc.uri.toString()) === abort) {
        this.running.delete(doc.uri.toString());
      }
    }
  }

  private cancel(uri: vscode.Uri): void {
    const key = uri.toString();
    const t = this.timers.get(key);
    if (t && !config().get<boolean>('scanOnType')) {
      clearTimeout(t);
      this.timers.delete(key);
    }
    this.running.get(key)?.abort();
    this.running.delete(key);
  }

  private async scanSecrets(
    doc: vscode.TextDocument,
    signal: AbortSignal,
  ): Promise<void> {
    const text = doc.getText();
    if (Buffer.byteLength(text, 'utf8') > MAX_SCAN_BYTES) {
      return;
    }
    const version = doc.version;
    const repo = await this.s.repoFor(doc.uri);
    const label = repo
      ? this.s.workspaces.relativePath(doc.uri, repo)
      : path.basename(doc.uri.fsPath);
    const args = ['secrets', 'scan-file', '--stdin', flag('path', label)];
    if (repo?.ownerRepo) {
      args.push(flag('repository', repo.ownerRepo));
    }
    try {
      const data = await this.s.cli.json(args, {
        cwd: this.s.cwdFor(repo),
        stdin: text,
        signal,
        timeoutMs: SECRETS_TIMEOUT_MS,
        maxBytes: 2_000_000,
      });
      if (signal.aborted || doc.isClosed || doc.version !== version) {
        return;
      }
      const diags = parseSecretHits(data).map((h) => {
        const startLine = clampLine(doc, h.startLine - 1);
        const endLine = clampLine(doc, h.endLine - 1);
        const range =
          h.startColumn > 0 || h.endColumn > 0
            ? new vscode.Range(
                startLine,
                Math.max(0, h.startColumn - 1),
                endLine,
                h.endColumn > 0
                  ? h.endColumn
                  : doc.lineAt(endLine).range.end.character,
              )
            : doc.lineAt(startLine).range;
        const d = new vscode.Diagnostic(range, h.message, toSeverity(h.level));
        d.source = DIAGNOSTIC_SOURCE;
        return d;
      });
      this.secrets.set(doc.uri, diags);
      this.scanned.fire();
    } catch (err) {
      if (!(err instanceof CliError && err.kind === 'cancelled')) {
        this.s.log(`secrets scan of ${label} failed: ${describeError(err)}`);
      }
    }
  }

  private async checkPackages(
    doc: vscode.TextDocument,
    signal: AbortSignal,
  ): Promise<void> {
    const kind = manifestKind(doc.uri.fsPath);
    if (
      !kind ||
      config().get<boolean>('packagePolicy') === false ||
      !this.s.account.signedIn
    ) {
      return;
    }
    const repo = await this.s.repoFor(doc.uri);
    if (!repo) {
      return;
    }
    const version = doc.version;
    const current = parseManifest(kind, doc.getText());
    const rel = this.s.workspaces
      .relativePath(doc.uri, repo)
      .split(path.sep)
      .join('/');
    const baseText = await this.gitShow(repo.root, rel);
    const changed = changedDependencies(
      current,
      baseText === undefined ? undefined : parseManifest(kind, baseText),
    );
    if (changed.length === 0) {
      this.packages.delete(doc.uri);
      this.verdictsByUri.delete(doc.uri.toString());
      return;
    }
    try {
      const { results, problems } = await checkDependencies(
        this.s.cli,
        changed,
        repo.root,
        signal,
      );
      if (doc.isClosed || doc.version !== version) {
        return;
      }
      for (const p of problems) {
        this.s.log(`${rel}: ${p}`);
      }
      this.verdictsByUri.set(doc.uri.toString(), results);
      const diags = results.flatMap((v) => {
        if (v.level === undefined) {
          return [];
        }
        const detail = v.advisories.length
          ? `\n${v.advisories.join('\n')}`
          : '';
        const d = new vscode.Diagnostic(
          lineRange(doc, v.dependency.line),
          `${v.message}${detail}`,
          toSeverity(v.level),
        );
        d.source = DIAGNOSTIC_SOURCE;
        this.exceptions.mark(d, v);
        return [d];
      });
      this.packages.set(doc.uri, diags);
      this.scanned.fire();
    } catch (err) {
      if (!(err instanceof CliError && err.kind === 'cancelled')) {
        this.s.log(`package check of ${rel} failed: ${describeError(err)}`);
      }
    }
  }

  // gitShow returns the committed content of rel at HEAD, or undefined for a
  // new or untracked file.
  private async gitShow(
    root: string,
    rel: string,
  ): Promise<string | undefined> {
    return new Promise((resolve) => {
      execFile(
        'git',
        [
          '-C',
          root,
          '-c',
          'core.fsmonitor=false',
          '--no-pager',
          'show',
          `HEAD:${rel}`,
        ],
        {
          timeout: GIT_TIMEOUT_MS,
          maxBuffer: 4 * 1024 * 1024,
          windowsHide: true,
        },
        (err, stdout) => resolve(err ? undefined : stdout),
      );
    });
  }

  // showFindings sets the repository findings on one document, loading the
  // repository's findings when they are not cached.
  async showFindings(doc: vscode.TextDocument): Promise<void> {
    if (!this.s.enabled() || !this.s.account.signedIn) {
      return;
    }
    const repo = await this.s.repoFor(doc.uri);
    if (!repo?.ownerRepo) {
      return;
    }
    const cached = this.s.store.get(repo.ownerRepo);
    if (cached) {
      this.setFindings(doc, repo);
      return;
    }
    try {
      await this.s.store.load(repo.ownerRepo, repo.root);
    } catch (err) {
      if (!(err instanceof CliError && err.kind === 'cancelled')) {
        this.s.log(
          `could not read the findings of ${repo.ownerRepo}: ${describeError(err)}`,
        );
      }
    }
  }

  private refreshFindings(): void {
    this.findings.clear();
    for (const doc of vscode.workspace.textDocuments) {
      void this.s.repoFor(doc.uri).then((repo) => {
        if (repo?.ownerRepo && this.s.store.get(repo.ownerRepo)) {
          this.setFindings(doc, repo);
        }
      });
    }
  }

  private setFindings(doc: vscode.TextDocument, repo: WorkspaceRepo): void {
    const entry = this.s.store.get(repo.ownerRepo);
    const rel = this.s.workspaces
      .relativePath(doc.uri, repo)
      .split(path.sep)
      .join('/');
    const list = entry?.byPath.get(rel) ?? [];
    const diags = list.map((f) => this.findingDiagnostic(doc, f));
    this.findings.set(doc.uri, diags);
  }

  private findingDiagnostic(
    doc: vscode.TextDocument,
    f: NullifyFinding,
  ): vscode.Diagnostic {
    const range = f.startLine
      ? lineRange(doc, f.startLine, f.endLine)
      : new vscode.Range(0, 0, 0, 0);
    const d = new vscode.Diagnostic(
      range,
      findingMessage(f),
      toSeverity(priorityLevel(f.priority, f.severity)),
    );
    d.source = DIAGNOSTIC_SOURCE;
    d.code = `${FINDING_CODE_PREFIX}${f.id}`;
    return d;
  }

  findingAt(doc: vscode.TextDocument, range: vscode.Range): NullifyFinding[] {
    return (this.findings.get(doc.uri) ?? [])
      .filter((d) => d.range.intersection(range) !== undefined)
      .flatMap((d) => {
        const f = findingOfDiagnostic(this.s, d);
        return f ? [f] : [];
      });
  }

  private hover(
    doc: vscode.TextDocument,
    pos: vscode.Position,
  ): vscode.Hover | undefined {
    const found = this.findingAt(doc, new vscode.Range(pos, pos));
    if (found.length === 0) {
      return undefined;
    }
    const md = new vscode.MarkdownString(
      found.slice(0, 3).map(findingHover).join('\n\n---\n\n'),
    );
    md.isTrusted = false;
    md.supportHtml = false;
    md.supportThemeIcons = false;
    return new vscode.Hover(md);
  }
}

export function findingOfDiagnostic(
  s: Services,
  d: vscode.Diagnostic,
): NullifyFinding | undefined {
  const code = typeof d.code === 'object' ? d.code.value : d.code;
  if (
    d.source !== DIAGNOSTIC_SOURCE ||
    typeof code !== 'string' ||
    !code.startsWith(FINDING_CODE_PREFIX)
  ) {
    return undefined;
  }
  return s.store.find(code.slice(FINDING_CODE_PREFIX.length));
}
