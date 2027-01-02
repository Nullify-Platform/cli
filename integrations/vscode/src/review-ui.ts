import * as path from 'path';
import * as vscode from 'vscode';

import { CliError, describeError } from './cli';
import { resolveFilePath } from './deeplink';
import { lineRange, toSeverity } from './diagnostics-ui';
import { DIAGNOSTIC_SOURCE } from './presentation';
import { runReview, type ReviewOutcome } from './review';
import {
  afterEdit,
  reviewView,
  type ReviewScope,
  type ReviewState,
} from './reviewstate';
import type { Services } from './services';
import { runGit, scmRoot } from './staged';

// Reviews the local change from the Source Control view, the Nullify view or
// the command palette. The status bar holds the state of the last review:
// running, clean, issues, not finished or failed.

const RUNNING_CONTEXT = 'nullify.reviewRunning';

interface Target {
  readonly root: string;
  readonly ownerRepo: string;
}

export class Reviews implements vscode.Disposable {
  private readonly problems =
    vscode.languages.createDiagnosticCollection('nullify-review');
  private readonly item = vscode.window.createStatusBarItem(
    'nullify.review',
    vscode.StatusBarAlignment.Left,
    0,
  );
  private state: ReviewState = { kind: 'none' };
  private root = '';
  private abort: AbortController | undefined;

  constructor(private readonly s: Services) {
    this.item.name = 'Nullify review';
  }

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.commands.registerCommand('nullify.reviewChanges', (from) =>
        this.review('changes', from),
      ),
      vscode.commands.registerCommand('nullify.reviewStaged', (from) =>
        this.review('staged', from),
      ),
      vscode.commands.registerCommand('nullify.cancelReview', () =>
        this.abort?.abort(),
      ),
      vscode.commands.registerCommand('nullify.reviewResult', () =>
        this.showResult(),
      ),
      vscode.workspace.onDidSaveTextDocument((doc) => {
        const rel = this.root && path.relative(this.root, doc.uri.fsPath);
        if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
          this.set(afterEdit(this.state));
        }
      }),
      this.s.onDidChangeAccount(() => {
        this.abort?.abort();
        this.problems.clear();
        this.set({ kind: 'none' });
      }),
    );
  }

  dispose(): void {
    this.abort?.abort();
    this.problems.dispose();
    this.item.dispose();
  }

  private set(state: ReviewState): void {
    this.state = state;
    void vscode.commands.executeCommand(
      'setContext',
      RUNNING_CONTEXT,
      state.kind === 'running',
    );
    const view = reviewView(state);
    if (!view) {
      this.item.hide();
      return;
    }
    this.item.text = view.text;
    this.item.tooltip = view.tooltip;
    this.item.command =
      state.kind === 'running'
        ? 'nullify.cancelReview'
        : state.kind === 'failed' || (state.kind === 'done' && state.edited)
          ? {
              title: 'Review Again',
              command:
                state.scope === 'staged'
                  ? 'nullify.reviewStaged'
                  : 'nullify.reviewChanges',
              arguments: [{ rootUri: vscode.Uri.file(this.root) }],
            }
          : 'nullify.reviewResult';
    this.item.backgroundColor =
      view.tone === 'quiet'
        ? undefined
        : new vscode.ThemeColor(`statusBarItem.${view.tone}Background`);
    this.item.show();
  }

  // target is the repository of the Source Control entry that the person
  // selected, or the one of the active editor.
  private async target(from: unknown): Promise<Target | undefined> {
    const root = await scmRoot(runGit, from);
    await this.s.workspaces.ready();
    if (root === '') {
      return undefined;
    }
    if (root) {
      const known = this.s.workspaces.repos().find((r) => r.root === root);
      return { root, ownerRepo: known?.ownerRepo ?? '' };
    }
    return (await this.s.activeRepo()) ?? this.s.workspaces.repos()[0];
  }

  private async review(scope: ReviewScope, from?: unknown): Promise<void> {
    if (!vscode.workspace.isTrusted) {
      void vscode.window.showWarningMessage(
        'Nullify: trust this workspace before you review its changes.',
      );
      return;
    }
    const repo = await this.target(from);
    if (!repo) {
      void vscode.window.showWarningMessage(
        'Nullify: open a git repository to review its changes.',
      );
      return;
    }

    this.abort?.abort();
    const abort = new AbortController();
    this.abort = abort;
    this.root = repo.root;
    this.problems.clear();
    this.set({ kind: 'running', scope });
    let next: ReviewState;
    try {
      const outcome = await runReview(this.s.cli, scope, {
        cwd: repo.root,
        signal: abort.signal,
      });
      if (this.abort !== abort) {
        return;
      }
      await this.showIssues(repo, outcome);
      this.s.log(
        `review of ${repo.ownerRepo || repo.root}: ${outcome.summary}`,
      );
      if (outcome.notChecked) {
        this.s.log(`not checked: ${outcome.notChecked}`);
      }
      next = { kind: 'done', scope, outcome, edited: false };
    } catch (err) {
      const stopped = err instanceof CliError && err.kind === 'cancelled';
      next = stopped
        ? { kind: 'none' }
        : { kind: 'failed', scope, reason: describeError(err) };
      if (!stopped) {
        this.s.log(`the review failed: ${describeError(err)}`);
      }
    }
    if (this.abort !== abort) {
      return;
    }
    this.set(next);
    await this.notify(next);
  }

  private async notify(state: ReviewState): Promise<void> {
    const view = reviewView(state);
    if (!view?.message) {
      return;
    }
    const problems = 'Show Problems';
    const summary = 'Show Summary';
    const again = 'Review Again';
    const show = {
      quiet: vscode.window.showInformationMessage,
      warning: vscode.window.showWarningMessage,
      error: vscode.window.showErrorMessage,
    }[view.tone];
    const buttons =
      state.kind === 'done'
        ? state.outcome.issues.length > 0
          ? [problems, summary]
          : [summary]
        : [again];
    const choice = await show(view.message, ...buttons);
    if (choice === problems) {
      await vscode.commands.executeCommand('workbench.actions.view.problems');
    } else if (choice === summary) {
      this.s.output.show(true);
    } else if (choice === again && state.kind === 'failed') {
      await this.review(state.scope, { rootUri: vscode.Uri.file(this.root) });
    }
  }

  private async showResult(): Promise<void> {
    if (this.state.kind === 'done' && this.state.outcome.issues.length > 0) {
      await vscode.commands.executeCommand('workbench.actions.view.problems');
    } else {
      this.s.output.show(true);
    }
  }

  private async showIssues(
    repo: Target,
    outcome: ReviewOutcome,
  ): Promise<void> {
    const byFile = new Map<string, vscode.Diagnostic[]>();
    for (const issue of outcome.issues) {
      const abs = resolveFilePath(repo.root, issue.path);
      if (!abs) {
        continue;
      }
      let doc: vscode.TextDocument | undefined;
      try {
        doc = await vscode.workspace.openTextDocument(abs);
      } catch {
        doc = undefined;
      }
      const range = doc
        ? lineRange(doc, issue.startLine, issue.endLine)
        : new vscode.Range(issue.startLine - 1, 0, issue.endLine - 1, 0);
      const d = new vscode.Diagnostic(
        range,
        issue.message,
        toSeverity(issue.level),
      );
      d.source = DIAGNOSTIC_SOURCE;
      byFile.set(abs, [...(byFile.get(abs) ?? []), d]);
    }
    for (const [file, diags] of byFile) {
      this.problems.set(vscode.Uri.file(file), diags);
    }
  }
}
