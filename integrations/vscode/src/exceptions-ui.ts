import * as vscode from 'vscode';

import {
  packageActions,
  PACKAGE_CODE_PREFIX,
  parseRequest,
  reasonProblem,
  requestArgs,
  whyBlocked,
  type PackageAction,
} from './exceptions';
import type { PackageVerdict } from './packages';
import { DIAGNOSTIC_SOURCE } from './presentation';
import type { Services } from './services';
import { truncate } from './text';

// Quick fixes on a package that the organisation's policy refuses: why, and
// a request for an exception.

const REQUEST_TIMEOUT_MS = 60_000;

const COMMANDS: Record<PackageAction, string> = {
  why: 'nullify.whyPackageBlocked',
  request: 'nullify.requestPackageException',
  open: 'nullify.openPackageException',
};

const BUTTONS: Record<PackageAction, string> = {
  why: '',
  request: 'Request Exception…',
  open: 'Open Request',
};

// PackageExceptions keeps the refused packages that a diagnostic names, so a
// quick fix can find its package again.
export class PackageExceptions implements vscode.CodeActionProvider {
  private readonly blocked = new Map<string, PackageVerdict>();
  private readonly requested = new Map<string, string>();

  constructor(private readonly s: Services) {}

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, this, {
        providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
      }),
      ...(Object.keys(COMMANDS) as PackageAction[]).map((action) =>
        vscode.commands.registerCommand(COMMANDS[action], (spec: unknown) =>
          this.run(action, spec),
        ),
      ),
      this.s.onDidChangeAccount(() => {
        this.blocked.clear();
        this.requested.clear();
      }),
    );
  }

  // mark gives a refused package's diagnostic the code that its quick fixes
  // use.
  mark(d: vscode.Diagnostic, v: PackageVerdict): void {
    if (v.policy) {
      this.blocked.set(v.policy.spec, v);
      d.code = `${PACKAGE_CODE_PREFIX}${v.policy.spec}`;
    }
  }

  provideCodeActions(
    _doc: vscode.TextDocument,
    _range: vscode.Range,
    ctx: vscode.CodeActionContext,
  ): vscode.CodeAction[] {
    const seen = new Set<string>();
    return ctx.diagnostics.flatMap((d) => {
      const spec =
        d.source === DIAGNOSTIC_SOURCE &&
        typeof d.code === 'string' &&
        d.code.startsWith(PACKAGE_CODE_PREFIX)
          ? d.code.slice(PACKAGE_CODE_PREFIX.length)
          : '';
      const v = this.find(spec);
      if (!v || seen.has(spec)) {
        return [];
      }
      seen.add(spec);
      const name = truncate(v.dependency.name, 60);
      const titles: Record<PackageAction, string> = {
        why: `Nullify: Why is ${name} blocked?`,
        request: `Nullify: Request an exception for ${name}`,
        open: `Nullify: Open the exception request for ${name}`,
      };
      return packageActions(v).map((a) => {
        const action = new vscode.CodeAction(
          titles[a],
          vscode.CodeActionKind.QuickFix,
        );
        action.diagnostics = [d];
        action.command = {
          title: titles[a],
          command: COMMANDS[a],
          arguments: [spec],
        };
        return action;
      });
    });
  }

  // find adds a request made in this window, which the CLI's short policy
  // cache may not show yet.
  private find(spec: string): PackageVerdict | undefined {
    const v = this.blocked.get(spec);
    const url = this.requested.get(spec);
    return v?.policy && url
      ? { ...v, policy: { ...v.policy, requestUrl: url } }
      : v;
  }

  private async run(action: PackageAction, spec: unknown): Promise<void> {
    const v = typeof spec === 'string' ? this.find(spec) : undefined;
    if (!v?.policy) {
      void vscode.window.showInformationMessage(
        'Nullify: this package is no longer blocked here.',
      );
      return;
    }
    switch (action) {
      case 'why':
        return this.why(v, v.policy.spec);
      case 'request':
        return this.request(v, v.policy.spec);
      case 'open':
        await vscode.env.openExternal(
          vscode.Uri.parse(v.policy.requestUrl, true),
        );
    }
  }

  private async why(v: PackageVerdict, spec: string): Promise<void> {
    const next = packageActions(v)[0] ?? 'why';
    const button = BUTTONS[next];
    const choice = await vscode.window.showInformationMessage(
      `Your organisation blocks ${v.dependency.name} ${v.dependency.version ?? ''}`.trim(),
      { modal: true, detail: whyBlocked(v) },
      ...(button ? [button] : []),
    );
    if (choice && choice === button) {
      await this.run(next, spec);
    }
  }

  private async request(v: PackageVerdict, spec: string): Promise<void> {
    const reason = await vscode.window.showInputBox({
      title: `Request an exception for ${v.dependency.name} ${v.dependency.version ?? ''}`,
      prompt: 'Why do you need it? Your security team reads this.',
      ignoreFocusOut: true,
      validateInput: (input) =>
        input === '' ? undefined : reasonProblem(input),
    });
    if (reason === undefined) {
      return;
    }
    const problem = reasonProblem(reason);
    if (problem) {
      void vscode.window.showWarningMessage(
        `Nullify: no request was sent. ${problem}`,
      );
      return;
    }

    let data: unknown;
    try {
      data = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Window,
          title: 'Nullify: sending the request',
        },
        async () =>
          this.s.cli.json(requestArgs(spec, reason), {
            cwd: this.s.cwdFor(await this.s.activeRepo()),
            timeoutMs: REQUEST_TIMEOUT_MS,
          }),
      );
    } catch (err) {
      this.s.showError('could not request the exception', err);
      return;
    }
    const sent = parseRequest(data);
    if (!sent) {
      void vscode.window.showWarningMessage(
        'Nullify: the CLI did not confirm the request. Check the exception requests in Nullify before you send it again.',
      );
      return;
    }
    if (sent.url) {
      this.requested.set(spec, sent.url);
    }
    const open = 'Open Request';
    const choice = await vscode.window.showInformationMessage(
      sent.approved
        ? `Nullify: the exception for ${v.dependency.name} is approved. Install the package again.`
        : `Nullify: sent the request for ${v.dependency.name}. Your security team decides.`,
      ...(sent.url ? [open] : []),
    );
    if (choice === open) {
      await this.run('open', spec);
    }
  }
}
