import { existsSync } from 'fs';
import * as os from 'os';
import * as vscode from 'vscode';

import {
  integrateArgs,
  listNames,
  presentAgents,
  readPlan,
  renderPlans,
  supportedTargets,
  type Agent,
  type Plan,
  type Scope,
} from './agents';
import { describeError, resolveExecutable } from './cli';
import type { Services } from './services';

// "Set Up Coding Agents": finds the agents on this machine, shows what
// `nullify integrate` would change, and applies it only after the person
// agrees. The offer appears once on this machine, whatever the answer.

const PLAN_SCHEME = 'nullify-plan';
const OFFERED_KEY = 'nullify.agentsOffered';
const INTEGRATE_TIMEOUT_MS = 60_000;
const COMMAND = 'nullify.setUpAgents';
const APPLY = 'nullify.applyAgentPlan';
const WAITING_CONTEXT = 'nullify.agentPlanWaiting';

export class AgentSetup implements vscode.TextDocumentContentProvider {
  private readonly changed = new vscode.EventEmitter<vscode.Uri>();
  readonly onDidChange = this.changed.event;
  private text = '';
  private answer: ((apply: boolean) => void) | undefined;
  private readonly uri = vscode.Uri.from({
    scheme: PLAN_SCHEME,
    path: '/Nullify agent setup.txt',
  });

  constructor(
    private readonly s: Services,
    private readonly state: vscode.Memento,
    private readonly onApplied: () => void,
  ) {}

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      this.changed,
      vscode.workspace.registerTextDocumentContentProvider(PLAN_SCHEME, this),
      vscode.commands.registerCommand(COMMAND, () => this.setUp()),
      vscode.commands.registerCommand(APPLY, () => this.answer?.(true)),
      vscode.window.tabGroups.onDidChangeTabs((e) => {
        if (
          e.closed.some(
            (t) =>
              t.input instanceof vscode.TabInputText &&
              t.input.uri.scheme === PLAN_SCHEME,
          )
        ) {
          this.answer?.(false);
        }
      }),
      this.s.onDidChangeAccount(() => void this.offer()),
    );
  }

  provideTextDocumentContent(): string {
    return this.text;
  }

  // offer asks once, after sign-in, when an agent that the CLI can set up is
  // on this machine.
  private async offer(): Promise<void> {
    if (
      !this.s.account.signedIn ||
      !vscode.workspace.isTrusted ||
      !vscode.workspace.workspaceFolders?.length ||
      this.state.get<boolean>(OFFERED_KEY)
    ) {
      return;
    }
    let agents: Agent[];
    try {
      agents = await this.present();
    } catch (err) {
      this.s.log(`agent setup: ${describeError(err)}`);
      return;
    }
    if (agents.length === 0 || this.state.get<boolean>(OFFERED_KEY)) {
      return;
    }
    await this.state.update(OFFERED_KEY, true);
    const setUp = 'Set Up…';
    const choice = await vscode.window.showInformationMessage(
      `Nullify can check packages and secrets for ${listNames(agents.map((a) => a.label))}. You see every change first.`,
      setUp,
      'Not Now',
    );
    if (choice === setUp) {
      await this.setUp();
    }
  }

  private async present(): Promise<Agent[]> {
    const help = await this.s.cli.run(['integrate', '--help'], {
      cwd: os.homedir(),
      timeoutMs: 10_000,
    });
    return presentAgents(
      {
        home: os.homedir(),
        hasProgram: (name) => resolveExecutable(name) !== undefined,
        exists: existsSync,
      },
      supportedTargets(help),
    );
  }

  private async setUp(): Promise<void> {
    if (!vscode.workspace.isTrusted) {
      void vscode.window.showWarningMessage(
        'Nullify: trust this workspace before you set up coding agents.',
      );
      return;
    }
    let agents: Agent[];
    try {
      agents = await this.present();
    } catch (err) {
      this.s.showError('could not look for coding agents', err);
      return;
    }
    if (agents.length === 0) {
      void vscode.window.showInformationMessage(
        'Nullify: no coding agent that this CLI can set up was found on this machine.',
      );
      return;
    }

    const picks = await vscode.window.showQuickPick(
      agents.map((agent) => ({ label: agent.label, picked: true, agent })),
      {
        canPickMany: true,
        title: 'Set Up Coding Agents (1 of 2)',
        placeHolder: 'Agents found on this machine',
      },
    );
    if (!picks || picks.length === 0) {
      return;
    }
    const root = (await this.root()) ?? os.homedir();
    const scope = await this.pickScope(root);
    if (!scope) {
      return;
    }

    const plans = await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Window,
        title: 'Nullify: reading what would change',
      },
      () =>
        Promise.all(picks.map(({ agent }) => this.plan(agent, scope, root))),
    );
    await this.show(renderPlans(plans));

    const ready = plans.filter((p) => p.changes);
    if (ready.length === 0) {
      void vscode.window.showInformationMessage(
        'Nullify: there is nothing to change. The document shows why, and any step that you do yourself.',
      );
      return;
    }
    if (await this.agree(ready)) {
      await this.apply(ready, scope, root);
    }
  }

  // agree waits for the person's answer. The editor hides a notification
  // after a while, so the plan itself also has a Make Changes button. Closing
  // the plan means no.
  private async agree(plans: readonly Plan[]): Promise<boolean> {
    this.answer?.(false);
    const setWaiting = (on: boolean): void =>
      void vscode.commands.executeCommand('setContext', WAITING_CONTEXT, on);
    const apply = 'Make Changes';
    setWaiting(true);
    let mine: ((apply: boolean) => void) | undefined;
    const answer = new Promise<boolean>((resolve) => {
      mine = resolve;
      this.answer = resolve;
    });
    void vscode.window
      .showInformationMessage(
        `Make these changes for ${listNames(plans.map((p) => p.agent.label))}? You can also use the check mark above the plan.`,
        apply,
        'Cancel',
      )
      .then((choice) => {
        if (choice) {
          mine?.(choice === apply);
        }
      });
    const agreed = await answer;
    if (this.answer === mine) {
      this.answer = undefined;
      setWaiting(false);
    }
    return agreed;
  }

  private async root(): Promise<string | undefined> {
    const repo = await this.s.activeRepo();
    return repo?.root ?? vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  }

  private async pickScope(root: string): Promise<Scope | undefined> {
    if (root === os.homedir()) {
      return 'user';
    }
    const pick = await vscode.window.showQuickPick(
      [
        {
          label: 'This project',
          description: 'Writes files that you can commit and share',
          scope: 'project' as const,
        },
        {
          label: 'All my projects',
          description: 'Writes to your own settings',
          scope: 'user' as const,
        },
      ],
      { title: 'Set Up Coding Agents (2 of 2)', placeHolder: 'Set up for' },
    );
    return pick?.scope;
  }

  private async plan(agent: Agent, scope: Scope, cwd: string): Promise<Plan> {
    try {
      return readPlan(
        agent,
        await this.s.cli.run(integrateArgs(agent.id, scope, 'dry-run'), {
          cwd,
          timeoutMs: INTEGRATE_TIMEOUT_MS,
        }),
      );
    } catch (err) {
      return { agent, text: '', changes: false, error: describeError(err) };
    }
  }

  private async apply(
    plans: readonly Plan[],
    scope: Scope,
    cwd: string,
  ): Promise<void> {
    const done: string[] = [];
    for (const { agent } of plans) {
      try {
        await this.s.cli.run(integrateArgs(agent.id, scope, 'yes'), {
          cwd,
          timeoutMs: INTEGRATE_TIMEOUT_MS,
        });
        // The CLI prints a diff of the settings file, which can hold the
        // tokens of other MCP servers, so its output stays out of the log.
        this.s.log(`Set up ${agent.label}.`);
        done.push(agent.label);
      } catch (err) {
        this.s.showError(`could not set up ${agent.label}`, err);
      }
    }
    this.onApplied();
    if (done.length > 0) {
      void vscode.window.showInformationMessage(
        `Nullify is set up for ${listNames(done)}. Restart a running agent session to use it.`,
      );
    }
  }

  private async show(text: string): Promise<void> {
    this.text = text;
    this.changed.fire(this.uri);
    const doc = await vscode.workspace.openTextDocument(this.uri);
    await vscode.window.showTextDocument(doc, { preview: false });
  }
}
