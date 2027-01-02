import { randomBytes } from 'crypto';
import { existsSync } from 'fs';
import { readFile } from 'fs/promises';
import * as vscode from 'vscode';

import { dashboardUrl, findingUrl, isHttpsUrl } from './account';
import {
  applyFileChange,
  fixFromRun,
  parseFixDiff,
  resolveFixTarget,
  type FixProposal,
} from './autofix';
import { CliError, describeError, flag, isSafeId } from './cli';
import { resolveFilePath } from './deeplink';
import { Diagnostics, findingOfDiagnostic, lineRange } from './diagnostics-ui';
import type { DiffReviewer } from './diff-ui';
import { AGENT_NAME, cursorPromptLink, editorKind, fixPrompt } from './editor';
import type { NullifyFinding } from './findings';
import { buildReport, renderReport, type Report } from './report';
import { config, Services } from './services';
import { safeLine, truncate } from './text';

// Actions on one finding: Explain, Fix with Nullify, Ask the editor's agent, Allowlist, Create
// ticket, Open in Nullify. Each goes through the CLI under the user's own
// login, so a refused permission comes back as the user's own RBAC error.

const TRIAGE_TIMEOUT_MS = 60_000;
const WRITE_TIMEOUT_MS = 60_000;
const FIX_TIMEOUT_MS = 20 * 60_000;
const MAX_REASON = 1000;
const VSCODE_CHAT = 'workbench.action.chat.open';

const AUTOFIX_DIFF_TYPES = new Set(['sast', 'sca_dependencies']);

export const COMMANDS = {
  explain: 'nullify.explainFinding',
  fix: 'nullify.fixFinding',
  askAgent: 'nullify.askAgentToFix',
  allowlist: 'nullify.allowlistFinding',
  ticket: 'nullify.createTicket',
  open: 'nullify.openInNullify',
  goTo: 'nullify.openFindingLocation',
} as const;

type FindingArg =
  NullifyFinding | { finding?: NullifyFinding } | string | undefined;

export class FindingActions implements vscode.CodeActionProvider {
  private readonly panels = new Map<string, vscode.WebviewPanel>();
  private readonly editor = editorKind(
    vscode.env.appName,
    vscode.env.uriScheme,
  );

  constructor(
    private readonly s: Services,
    private readonly diagnostics: Diagnostics,
    private readonly diffs: DiffReviewer,
  ) {}

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, this, {
        providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
      }),
      vscode.commands.registerCommand(COMMANDS.explain, (a: FindingArg) =>
        this.run(a, (f) => this.explain(f)),
      ),
      vscode.commands.registerCommand(COMMANDS.fix, (a: FindingArg) =>
        this.run(a, (f) => this.fix(f)),
      ),
      vscode.commands.registerCommand(COMMANDS.askAgent, (a: FindingArg) =>
        this.run(a, (f) => this.askAgent(f)),
      ),
      vscode.commands.registerCommand(COMMANDS.allowlist, (a: FindingArg) =>
        this.run(a, (f) => this.allowlist(f)),
      ),
      vscode.commands.registerCommand(COMMANDS.ticket, (a: FindingArg) =>
        this.run(a, (f) => this.ticket(f)),
      ),
      vscode.commands.registerCommand(COMMANDS.open, (a: FindingArg) =>
        this.run(a, (f) => this.openInNullify(f)),
      ),
      vscode.commands.registerCommand(COMMANDS.goTo, (a: FindingArg) =>
        this.run(a, (f) => this.goTo(f)),
      ),
    );
  }

  provideCodeActions(
    _doc: vscode.TextDocument,
    _range: vscode.Range,
    ctx: vscode.CodeActionContext,
  ): vscode.CodeAction[] {
    const out: vscode.CodeAction[] = [];
    const seen = new Set<string>();
    for (const d of ctx.diagnostics) {
      const f = findingOfDiagnostic(this.s, d);
      if (!f || seen.has(f.id)) {
        continue;
      }
      seen.add(f.id);
      const short = truncate(f.title, 60);
      const items: [string, string][] = [
        [`Nullify: Explain "${short}"`, COMMANDS.explain],
        [`Nullify: Fix "${short}"`, COMMANDS.fix],
        [
          `Nullify: Ask ${AGENT_NAME[this.editor]} to fix "${short}"`,
          COMMANDS.askAgent,
        ],
        [`Nullify: Allowlist or mark false positive`, COMMANDS.allowlist],
        [`Nullify: Create ticket`, COMMANDS.ticket],
        [`Nullify: Open in Nullify`, COMMANDS.open],
      ];
      for (const [title, command] of items) {
        const action = new vscode.CodeAction(
          title,
          vscode.CodeActionKind.QuickFix,
        );
        action.diagnostics = [d];
        action.command = { title, command, arguments: [f.id] };
        out.push(action);
      }
    }
    return out;
  }

  private resolve(a: FindingArg): NullifyFinding | undefined {
    if (typeof a === 'string') {
      return isSafeId(a) ? this.s.store.find(a) : undefined;
    }
    if (a && 'finding' in a) {
      return a.finding;
    }
    if (a && 'id' in a && isSafeId(a.id)) {
      return this.s.store.find(a.id) ?? a;
    }
    const editor = vscode.window.activeTextEditor;
    return editor
      ? this.diagnostics.findingAt(editor.document, editor.selection)[0]
      : undefined;
  }

  private async run(
    a: FindingArg,
    fn: (f: NullifyFinding) => Promise<void>,
  ): Promise<void> {
    const f = this.resolve(a);
    if (!f) {
      void vscode.window.showInformationMessage(
        'Nullify: no Nullify finding is selected.',
      );
      return;
    }
    await fn(f);
  }

  private async cwd(): Promise<string> {
    return this.s.cwdFor(await this.s.activeRepo());
  }

  private async readTriage(f: NullifyFinding): Promise<unknown> {
    return vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Window,
        title: 'Nullify: reading the triage report',
      },
      async () =>
        this.s.cli.json(
          [
            'findings',
            'triage',
            flag('type', f.type),
            '-o',
            'json',
            '--',
            f.id,
          ],
          { cwd: await this.cwd(), timeoutMs: TRIAGE_TIMEOUT_MS },
        ),
    );
  }

  // askAgent fills in the chat of the editor's own agent with the finding.
  // The person reads the prompt and sends it.
  private async askAgent(f: NullifyFinding): Promise<void> {
    let report: Report | undefined;
    try {
      report = buildReport(f, await this.readTriage(f));
    } catch (err) {
      this.s.log(
        `the agent prompt has no triage report for ${f.id}: ${describeError(err)}`,
      );
    }
    const prompt = fixPrompt(f, report);
    if (await this.fillChat(prompt, f)) {
      return;
    }
    await vscode.env.clipboard.writeText(prompt);
    void vscode.window.showInformationMessage(
      `Nullify copied a prompt for this finding. Paste it into the chat of ${AGENT_NAME[this.editor]}.`,
    );
  }

  private async fillChat(prompt: string, f: NullifyFinding): Promise<boolean> {
    if (this.editor === 'cursor') {
      const link = cursorPromptLink(prompt);
      // openExternal encodes a Uri a second time, so Cursor gets the string.
      return (
        link !== undefined &&
        vscode.env.openExternal(link as unknown as vscode.Uri)
      );
    }
    if (
      this.editor !== 'vscode' ||
      !(await vscode.commands.getCommands(true)).includes(VSCODE_CHAT)
    ) {
      return false;
    }
    const repo = await this.s.activeRepo();
    const abs = repo && f.path ? resolveFilePath(repo.root, f.path) : undefined;
    try {
      await vscode.commands.executeCommand(VSCODE_CHAT, {
        query: prompt,
        isPartialQuery: true,
        mode: 'agent',
        attachFiles: abs && existsSync(abs) ? [vscode.Uri.file(abs)] : [],
      });
      return true;
    } catch (err) {
      this.s.log(`could not open the chat: ${String(err)}`);
      return false;
    }
  }

  private async explain(f: NullifyFinding): Promise<void> {
    let data: unknown;
    try {
      data = await this.readTriage(f);
    } catch (err) {
      this.s.showError('could not read the triage report', err);
      return;
    }
    const report = buildReport(f, data);
    let panel = this.panels.get(f.id);
    if (!panel) {
      panel = vscode.window.createWebviewPanel(
        'nullify.report',
        `Nullify: ${truncate(f.title, 40)}`,
        vscode.ViewColumn.Beside,
        {
          enableScripts: false,
          enableCommandUris: false,
          enableFindWidget: true,
          localResourceRoots: [],
        },
      );
      this.panels.set(f.id, panel);
      panel.onDidDispose(() => this.panels.delete(f.id));
    }
    panel.webview.html = renderReport(
      report,
      randomBytes(16).toString('base64'),
      panel.webview.cspSource,
    );
    panel.reveal();
  }

  // fix shows a finished autofix when Nullify has one, and otherwise offers
  // to start a fix run. The user accepts or rejects each file in a diff.
  private async fix(f: NullifyFinding): Promise<void> {
    const repo = await this.s.activeRepo();
    if (!repo) {
      void vscode.window.showWarningMessage(
        'Nullify: open the repository of this finding to fix it here.',
      );
      return;
    }
    let proposal: FixProposal | undefined;
    if (AUTOFIX_DIFF_TYPES.has(f.type)) {
      try {
        proposal = parseFixDiff(
          await this.s.cli.json(
            [
              'findings',
              'fix-diff',
              flag('type', f.type),
              '-o',
              'json',
              '--',
              f.id,
            ],
            {
              cwd: repo.root,
              timeoutMs: TRIAGE_TIMEOUT_MS,
            },
          ),
        );
      } catch (err) {
        if (
          err instanceof CliError &&
          (err.kind === 'auth' ||
            err.kind === 'access' ||
            err.kind === 'missing')
        ) {
          this.s.showError('could not read the fix', err);
          return;
        }
        this.s.log(`no finished fix for ${f.id}: ${String(err)}`);
      }
    }
    if (!proposal) {
      const start = 'Start Fix';
      const choice = await vscode.window.showInformationMessage(
        'Nullify has no finished fix for this finding. Start a fix now?',
        {
          modal: true,
          detail:
            'The fix runs on Nullify and can take several minutes. Depending on your organisation settings, it can open a pull request.',
        },
        start,
      );
      if (choice !== start) {
        return;
      }
      try {
        proposal = await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: 'Nullify is fixing the finding',
            cancellable: true,
          },
          async (_p, token) => {
            const abort = new AbortController();
            token.onCancellationRequested(() => abort.abort());
            return fixFromRun(
              await this.s.cli.json(
                ['fix', flag('type', f.type), '-o', 'json', '--', f.id],
                {
                  cwd: repo.root,
                  signal: abort.signal,
                  timeoutMs: FIX_TIMEOUT_MS,
                },
              ),
            );
          },
        );
      } catch (err) {
        if (err instanceof CliError && err.kind === 'cancelled') {
          void vscode.window.showInformationMessage(
            'Nullify: stopped waiting. The fix keeps running on Nullify.',
          );
          return;
        }
        this.s.showError('the fix did not finish', err);
        return;
      }
    }
    if (!proposal) {
      void vscode.window.showInformationMessage(
        'Nullify: the fix has no change to show here. It may have opened a pull request; open the finding in Nullify.',
      );
      return;
    }
    await this.reviewProposal(f, repo.root, proposal);
  }

  private async reviewProposal(
    f: NullifyFinding,
    root: string,
    proposal: FixProposal,
  ): Promise<void> {
    if (proposal.explanation) {
      this.s.log(`fix for ${f.id}: ${proposal.explanation}`);
    }
    let applied = 0;
    for (const [i, change] of proposal.files.entries()) {
      const target = await resolveFixTarget(root, change.path, change.isNew);
      if (!target.ok) {
        void vscode.window.showWarningMessage(
          `Nullify: cannot apply the fix to ${safeLine(change.path)}: ${target.reason}.`,
        );
        continue;
      }
      const abs = target.abs;
      if (change.isDeleted) {
        void vscode.window.showWarningMessage(
          `Nullify: the fix deletes ${change.path}. Delete it yourself if you agree.`,
        );
        continue;
      }
      const uri = vscode.Uri.file(abs);
      const open = vscode.workspace.textDocuments.find(
        (d) => d.uri.fsPath === abs,
      );
      let original = '';
      if (open) {
        original = open.getText();
      } else if (!change.isNew) {
        try {
          original = await readFile(abs, 'utf8');
        } catch {
          void vscode.window.showWarningMessage(
            `Nullify: ${change.path} is not in your local copy.`,
          );
          continue;
        }
      }
      const result = applyFileChange(original, change);
      if (!result.ok) {
        void vscode.window.showWarningMessage(
          `Nullify: cannot show the fix for ${change.path}: ${result.reason}.`,
        );
        continue;
      }
      const decision = await this.diffs.open({
        id: `fix-${f.id}-${i}`,
        filePath: abs,
        original,
        proposed: result.content,
        title: `Nullify fix: ${safeLine(change.path)} (accept or reject)`,
      });
      if (decision.kind !== 'accepted') {
        continue;
      }
      const recheck = await resolveFixTarget(root, change.path, change.isNew);
      if (!recheck.ok || recheck.abs !== abs) {
        void vscode.window.showWarningMessage(
          `Nullify: ${safeLine(change.path)} changed while the fix was open. Nothing was written.`,
        );
        continue;
      }
      const edit = new vscode.WorkspaceEdit();
      if (change.isNew && !open) {
        edit.createFile(uri, { overwrite: false, ignoreIfExists: false });
        edit.insert(uri, new vscode.Position(0, 0), decision.content);
      } else {
        const doc = open ?? (await vscode.workspace.openTextDocument(uri));
        if (doc.getText() !== original) {
          void vscode.window.showWarningMessage(
            `Nullify: ${change.path} changed while the fix was open. Nothing was written.`,
          );
          continue;
        }
        edit.replace(
          uri,
          new vscode.Range(0, 0, doc.lineCount, 0),
          decision.content,
        );
      }
      if (await vscode.workspace.applyEdit(edit)) {
        applied += 1;
      }
    }
    void vscode.window.showInformationMessage(
      applied > 0
        ? `Nullify: applied the fix to ${applied} ${applied === 1 ? 'file' : 'files'}. Review and save it.`
        : 'Nullify: no change was applied.',
    );
  }

  private async allowlist(f: NullifyFinding): Promise<void> {
    const kinds = [
      {
        label: 'False positive',
        description: 'This is not a real issue',
        type: 'UserFalsePositive',
      },
      {
        label: 'Accept the risk',
        description: 'Real, but we accept it',
        type: 'UserAssumeRisk',
      },
      {
        label: 'Already fixed',
        description: 'The code no longer has it',
        type: 'UserFixed',
      },
      { label: 'Other', description: '', type: 'UserOther' },
    ];
    const pick = await vscode.window.showQuickPick(kinds, {
      placeHolder: `Allowlist "${truncate(f.title, 60)}" as…`,
    });
    if (!pick) {
      return;
    }
    const reason = await vscode.window.showInputBox({
      prompt: 'Why? Nullify records this reason with the finding.',
      ignoreFocusOut: true,
      validateInput: (v) =>
        v.trim() === ''
          ? 'A reason is required.'
          : v.length > MAX_REASON
            ? `Use at most ${MAX_REASON} characters.`
            : undefined,
    });
    if (!reason?.trim()) {
      return;
    }
    try {
      await this.s.cli.json(
        [
          'findings',
          'allowlist',
          flag('type', f.type),
          flag('allowlist-type', pick.type),
          flag('reason', safeLine(reason)),
          '-o',
          'json',
          '--',
          f.id,
        ],
        { cwd: await this.cwd(), timeoutMs: WRITE_TIMEOUT_MS },
      );
    } catch (err) {
      this.s.showError('could not allowlist the finding', err);
      return;
    }
    void vscode.window.showInformationMessage(
      `Nullify: allowlisted "${truncate(f.title, 60)}" as ${pick.label.toLowerCase()}.`,
    );
    await this.refresh();
  }

  private async ticket(f: NullifyFinding): Promise<void> {
    const create = 'Create Ticket';
    const choice = await vscode.window.showInformationMessage(
      `Create a ticket for "${truncate(f.title, 80)}"?`,
      {
        modal: true,
        detail:
          'Nullify creates it in the ticketing integration your organisation set up.',
      },
      create,
    );
    if (choice !== create) {
      return;
    }
    try {
      await this.s.cli.json(
        [
          'findings',
          'create-ticket',
          flag('type', f.type),
          '-o',
          'json',
          '--',
          f.id,
        ],
        {
          cwd: await this.cwd(),
          timeoutMs: WRITE_TIMEOUT_MS,
        },
      );
    } catch (err) {
      this.s.showError('could not create the ticket', err);
      return;
    }
    void vscode.window.showInformationMessage('Nullify: created the ticket.');
  }

  private async openInNullify(f: NullifyFinding): Promise<void> {
    const base = dashboardUrl(
      this.s.account.host,
      config().inspect<string>('dashboardUrl')?.globalValue ?? '',
    );
    if (!base) {
      void vscode.window.showWarningMessage(
        'Nullify: set nullify.dashboardUrl to the address of your Nullify dashboard.',
      );
      return;
    }
    const url = findingUrl(base, f.id);
    if (!isHttpsUrl(url)) {
      return;
    }
    await vscode.env.openExternal(vscode.Uri.parse(url, true));
  }

  private async goTo(f: NullifyFinding): Promise<void> {
    const repo = await this.s.activeRepo();
    const abs = repo && f.path ? resolveFilePath(repo.root, f.path) : undefined;
    if (!abs) {
      await this.explain(f);
      return;
    }
    try {
      const doc = await vscode.workspace.openTextDocument(abs);
      await vscode.window.showTextDocument(doc, {
        selection: f.startLine
          ? lineRange(doc, f.startLine, f.endLine)
          : undefined,
      });
    } catch {
      void vscode.window.showWarningMessage(
        `Nullify: ${f.path} is not in your local copy.`,
      );
    }
  }

  private async refresh(): Promise<void> {
    const repo = await this.s.activeRepo();
    if (repo?.ownerRepo) {
      await this.s.store
        .load(repo.ownerRepo, repo.root, true)
        .catch(() => undefined);
    }
  }
}
