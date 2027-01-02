import * as path from 'path';
import * as vscode from 'vscode';

import { CliError, describeError } from './cli';
import type { Diagnostics } from './diagnostics-ui';
import { resolveFilePath } from './deeplink';
import { lineRange } from './diagnostics-ui';
import type { PackageExceptions } from './exceptions-ui';
import { DIAGNOSTIC_SOURCE } from './presentation';
import { config, type Services } from './services';
import {
  checkStaged,
  commitHookMissing,
  HOOK_CHOICES,
  HOOK_OFFER,
  NOTHING_STAGED,
  runGit,
  scmRoot,
  stagedState,
  stagedStatus,
  type PackageCheck,
  type StagedResult,
} from './staged';
import { runCliTask } from './task-ui';

// Checks the staged change of every open repository when it changes, and
// shows what it finds in the Problems panel and the status bar. The editor
// gives an extension no way to stop a commit, so the one-time message also
// offers the CLI's Git hook, which can.

const DEBOUNCE_MS = 700;
const HOOKS_OFFERED_KEY = 'nullify.hooksOffered';
const SHOW = 'nullify.showStagedProblems';
const SET_UP_HOOKS = 'nullify.setUpGitHooks';

// The part of the built-in Git extension's API (version 1) in use here.
interface GitRepository {
  readonly rootUri: vscode.Uri;
  readonly state: {
    readonly indexChanges: readonly unknown[];
    readonly onDidChange: vscode.Event<void>;
  };
}

interface GitApi {
  readonly repositories: readonly GitRepository[];
  readonly onDidOpenRepository: vscode.Event<GitRepository>;
  readonly onDidCloseRepository: vscode.Event<GitRepository>;
}

interface Watched {
  readonly repo: GitRepository;
  readonly sub: vscode.Disposable;
  timer?: NodeJS.Timeout;
  abort?: AbortController;
  state: string;
  result: StagedResult;
}

export class StagedChecks implements vscode.Disposable {
  private readonly problems =
    vscode.languages.createDiagnosticCollection('nullify-staged');
  private readonly item = vscode.window.createStatusBarItem(
    'nullify.staged',
    vscode.StatusBarAlignment.Left,
    0,
  );
  private readonly watched = new Map<string, Watched>();

  constructor(
    private readonly s: Services,
    private readonly diagnostics: Diagnostics,
    private readonly exceptions: PackageExceptions,
    private readonly memento: vscode.Memento,
  ) {
    this.item.name = 'Nullify staged change';
    this.item.command = SHOW;
  }

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.commands.registerCommand(SHOW, () => this.showProblems()),
      vscode.commands.registerCommand(SET_UP_HOOKS, async (from) =>
        this.setUpHooks(await scmRoot(runGit, from)),
      ),
      this.diagnostics.onDidScan(() => this.render()),
      this.s.onDidChangeAccount(() => this.recheckAll()),
      vscode.workspace.onDidGrantWorkspaceTrust(() => this.recheckAll()),
      vscode.workspace.onDidChangeConfiguration((e) => {
        if (
          e.affectsConfiguration('nullify.checkStagedChanges') ||
          e.affectsConfiguration('nullify.packagePolicy') ||
          e.affectsConfiguration('nullify.enable')
        ) {
          this.recheckAll();
        }
      }),
    );
    void this.watchGit(context).catch((err) =>
      this.s.log(`staged change: ${String(err)}`),
    );
  }

  dispose(): void {
    for (const w of this.watched.values()) {
      this.stop(w);
    }
    this.problems.dispose();
    this.item.dispose();
  }

  private async watchGit(context: vscode.ExtensionContext): Promise<void> {
    const extension = vscode.extensions.getExtension<{
      getAPI(version: 1): GitApi;
    }>('vscode.git');
    if (!extension) {
      this.s.log('staged change: this editor has no Git extension');
      return;
    }
    const git = (await extension.activate()).getAPI(1);
    context.subscriptions.push(
      git.onDidOpenRepository((r) => this.watch(r)),
      git.onDidCloseRepository((r) => {
        const w = this.watched.get(r.rootUri.fsPath);
        if (w) {
          this.stop(w);
          this.watched.delete(r.rootUri.fsPath);
          this.render();
        }
      }),
    );
    git.repositories.forEach((r) => this.watch(r));
  }

  private watch(repo: GitRepository): void {
    const root = repo.rootUri.fsPath;
    if (this.watched.has(root)) {
      return;
    }
    const w: Watched = {
      repo,
      sub: repo.state.onDidChange(() => this.schedule(w)),
      state: '',
      result: NOTHING_STAGED,
    };
    this.watched.set(root, w);
    this.schedule(w);
  }

  private stop(w: Watched): void {
    clearTimeout(w.timer);
    w.abort?.abort();
    w.sub.dispose();
  }

  private recheckAll(): void {
    for (const w of this.watched.values()) {
      w.state = '';
      this.schedule(w);
    }
  }

  private schedule(w: Watched): void {
    clearTimeout(w.timer);
    w.timer = setTimeout(() => void this.check(w), DEBOUNCE_MS);
  }

  private async check(w: Watched): Promise<void> {
    const on =
      this.s.enabled() &&
      vscode.workspace.isTrusted &&
      config().get<boolean>('checkStagedChanges') !== false;
    if (!on || w.repo.state.indexChanges.length === 0) {
      w.abort?.abort();
      w.state = '';
      this.show(w, NOTHING_STAGED);
      return;
    }

    const root = w.repo.rootUri.fsPath;
    const abort = new AbortController();
    try {
      const state = await stagedState(runGit, root, abort.signal);
      if (state === w.state) {
        return;
      }
      w.abort?.abort();
      w.abort = abort;
      w.state = state;
      const result = await checkStaged(state, {
        cli: this.s.cli,
        git: runGit,
        root,
        packages: this.packageCheck(),
        signal: abort.signal,
      });
      if (w.abort === abort && !abort.signal.aborted) {
        this.show(w, result);
        await this.offerHooks(root, result);
      }
    } catch (err) {
      if (
        abort.signal.aborted ||
        (err instanceof CliError && err.kind === 'cancelled')
      ) {
        return;
      }
      w.state = '';
      this.show(w, {
        problems: [],
        notChecked: [
          `The staged change was not checked: ${describeError(err)}`,
        ],
      });
    }
  }

  // packageCheck is off until the first account check ends, so a signed-in
  // user never sees the signed-out note.
  private packageCheck(): PackageCheck {
    if (
      config().get<boolean>('packagePolicy') === false ||
      !this.s.accountChecked
    ) {
      return 'off';
    }
    return this.s.account.signedIn ? 'on' : 'signed-out';
  }

  private show(w: Watched, result: StagedResult): void {
    for (const note of result.notChecked) {
      this.s.log(`staged change: ${note}`);
    }
    w.result = result;
    this.render();
  }

  // render leaves out a problem that the editor already shows on the same
  // line of an open file, so nothing is listed twice.
  private render(): void {
    const byFile = new Map<string, vscode.Diagnostic[]>();
    for (const w of this.watched.values()) {
      for (const p of w.result.problems) {
        const abs = resolveFilePath(w.repo.rootUri.fsPath, p.path);
        if (!abs) {
          continue;
        }
        const uri = vscode.Uri.file(abs);
        const doc = vscode.workspace.textDocuments.find(
          (d) => d.uri.fsPath === abs,
        );
        if (this.diagnostics.shownAt(uri, p.line - 1)) {
          continue;
        }
        const d = new vscode.Diagnostic(
          doc
            ? lineRange(doc, p.line)
            : new vscode.Range(p.line - 1, 0, p.line - 1, 200),
          p.message,
          vscode.DiagnosticSeverity.Error,
        );
        d.source = DIAGNOSTIC_SOURCE;
        if (p.verdict) {
          this.exceptions.mark(d, p.verdict);
        }
        byFile.set(abs, [...(byFile.get(abs) ?? []), d]);
      }
    }
    this.problems.clear();
    for (const [file, list] of byFile) {
      this.problems.set(vscode.Uri.file(file), list);
    }

    const all = [...this.watched.values()].map((w) => w.result);
    const status = stagedStatus({
      problems: all.flatMap((r) => r.problems),
      notChecked: all.flatMap((r) => r.notChecked),
      signedOut: all.some((r) => r.signedOut),
    });
    if (!status) {
      this.item.hide();
      return;
    }
    this.item.text = status.text;
    this.item.tooltip = status.tooltip;
    this.item.backgroundColor = status.alert
      ? new vscode.ThemeColor('statusBarItem.errorBackground')
      : undefined;
    this.item.show();
  }

  private async showProblems(): Promise<void> {
    const first = [...this.watched.values()].flatMap((w) =>
      w.result.problems.map((p) => ({
        abs: resolveFilePath(w.repo.rootUri.fsPath, p.path),
        line: p.line,
      })),
    )[0];
    if (!first?.abs) {
      this.s.output.show(true);
      return;
    }
    try {
      const doc = await vscode.workspace.openTextDocument(first.abs);
      await vscode.window.showTextDocument(doc, {
        selection: lineRange(doc, first.line),
      });
    } catch {
      this.s.log(`could not open ${path.basename(first.abs)}`);
    }
    await vscode.commands.executeCommand('workbench.actions.view.problems');
  }

  // offerHooks shows one message on this machine, the first time that a
  // staged change has a problem and the repository has no Nullify hook.
  private async offerHooks(root: string, result: StagedResult): Promise<void> {
    if (
      result.problems.length === 0 ||
      this.memento.get<boolean>(HOOKS_OFFERED_KEY)
    ) {
      return;
    }
    const status = await this.s.cli
      .run(['hooks', 'status'], { cwd: root, timeoutMs: 15_000 })
      .catch(() => '');
    if (
      !commitHookMissing(status) ||
      this.memento.get<boolean>(HOOKS_OFFERED_KEY)
    ) {
      return;
    }
    await this.memento.update(HOOKS_OFFERED_KEY, true);
    const show = 'Show Problems';
    const setUp = 'Set Up Git Hook…';
    const choice = await vscode.window.showWarningMessage(
      HOOK_OFFER,
      show,
      setUp,
    );
    if (choice === show) {
      await this.showProblems();
    } else if (choice === setUp) {
      await this.setUpHooks(root);
    }
  }

  private async setUpHooks(at?: string): Promise<void> {
    const root =
      at ?? (await this.s.activeRepo())?.root ?? [...this.watched.keys()][0];
    if (!vscode.workspace.isTrusted || !root) {
      void vscode.window.showInformationMessage(
        'Nullify: open a trusted Git repository first.',
      );
      return;
    }
    const picks = await vscode.window.showQuickPick([...HOOK_CHOICES], {
      canPickMany: true,
      title: `Set up Git hooks in ${path.basename(root)}`,
      placeHolder: 'Nullify shows the hook and asks before it writes it',
    });
    if (picks && picks.length > 0) {
      await runCliTask(
        this.s,
        'Nullify',
        'Set up Git hooks',
        ['hooks', 'install', ...picks.map((p) => p.flag)],
        root,
      );
    }
  }
}
