import { stat } from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';

import { isValidHost, parseWhoami, SIGNED_OUT } from './account';
import { CliError, describeError, flag } from './cli';
import { binaryPath, Services } from './services';

// AccountController shows the sign-in state in the status bar and runs the
// CLI's own sign-in, sign-out and host commands. It learns the state only
// from `nullify whoami -o json`. It watches the modification time of the
// CLI's files to notice a sign-in from a terminal; it never reads them.

const POLL_MS = 5000;
const WHOAMI_TIMEOUT_MS = 20_000;

export const ACCOUNT_COMMANDS = {
  signIn: 'nullify.signIn',
  signOut: 'nullify.signOut',
  changeHost: 'nullify.changeHost',
  menu: 'nullify.accountMenu',
} as const;

export class AccountController implements vscode.Disposable {
  private readonly item = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Right,
    100,
  );
  private readonly timer: NodeJS.Timeout;
  private lastMtimes = '';
  private refreshing: Promise<void> | undefined;

  constructor(private readonly s: Services) {
    this.timer = setInterval(() => void this.poll(), POLL_MS);
  }

  dispose(): void {
    clearInterval(this.timer);
    this.item.dispose();
  }

  register(context: vscode.ExtensionContext): void {
    context.subscriptions.push(
      vscode.commands.registerCommand(ACCOUNT_COMMANDS.signIn, () =>
        this.signIn(),
      ),
      vscode.commands.registerCommand(ACCOUNT_COMMANDS.signOut, () =>
        this.signOut(),
      ),
      vscode.commands.registerCommand(ACCOUNT_COMMANDS.changeHost, () =>
        this.changeHost(),
      ),
      vscode.commands.registerCommand(ACCOUNT_COMMANDS.menu, () => this.menu()),
    );
    this.render();
    void this.refresh();
  }

  refresh(): Promise<void> {
    this.refreshing ??= this.doRefresh().finally(() => {
      this.refreshing = undefined;
    });
    return this.refreshing;
  }

  private async doRefresh(): Promise<void> {
    try {
      const data = await this.s.cli.json(['whoami', '-o', 'json'], {
        cwd: os.homedir(),
        timeoutMs: WHOAMI_TIMEOUT_MS,
      });
      this.s.setAccount(parseWhoami(data));
      this.setCliFound(true);
    } catch (err) {
      this.setCliFound(!(err instanceof CliError && err.kind === 'missing'));
      const reason =
        err instanceof CliError && err.kind === 'missing'
          ? describeError(err)
          : '';
      this.s.setAccount({ ...SIGNED_OUT, reason });
      if (!(err instanceof CliError && err.kind === 'auth')) {
        this.s.log(`whoami: ${describeError(err)}`);
      }
    }
    this.render();
  }

  private setCliFound(found: boolean): void {
    void vscode.commands.executeCommand(
      'setContext',
      'nullify.cliFound',
      found,
    );
  }

  private async poll(): Promise<void> {
    const dir = path.join(os.homedir(), '.nullify');
    const times = await Promise.all(
      ['config.json', 'credentials.json'].map((f) =>
        stat(path.join(dir, f)).then(
          (st) => st.mtimeMs,
          () => 0,
        ),
      ),
    );
    const current = times.join(':');
    if (current !== this.lastMtimes) {
      const first = this.lastMtimes === '';
      this.lastMtimes = current;
      if (!first) {
        await this.refresh();
      }
    }
  }

  private render(): void {
    const a = this.s.account;
    if (a.signedIn) {
      this.item.text = '$(shield) Nullify';
      this.item.tooltip = `Nullify: ${a.host}${a.org ? ` (${a.org})` : ''}`;
      this.item.command = ACCOUNT_COMMANDS.menu;
    } else {
      this.item.text = '$(shield) Nullify: Sign in';
      this.item.tooltip = a.reason || 'Sign in to Nullify';
      this.item.command = ACCOUNT_COMMANDS.signIn;
    }
    this.item.show();
  }

  // signIn runs `nullify auth login` in a terminal, where the CLI shows its
  // browser link and organisation picker. The status bar updates when the
  // CLI writes its login.
  private async signIn(): Promise<void> {
    const host = await vscode.window.showInputBox({
      prompt:
        'Your Nullify instance, for example acme.nullify.ai (leave empty to use the CLI default)',
      value: this.s.account.host,
      ignoreFocusOut: true,
      validateInput: (v) =>
        v.trim() === '' || isValidHost(v)
          ? undefined
          : 'Enter a host such as acme.nullify.ai',
    });
    if (host === undefined) {
      return;
    }
    const args = ['auth', 'login'];
    if (host.trim() !== '') {
      args.push(flag('host', host.trim()));
    }
    const binary = binaryPath();
    if (binary === undefined) {
      this.s.showError('could not sign in', new CliError('missing', ''));
      return;
    }
    const terminal = vscode.window.createTerminal({
      name: 'Nullify sign-in',
      shellPath: binary,
      shellArgs: args,
      cwd: os.homedir(),
      iconPath: new vscode.ThemeIcon('shield'),
    });
    terminal.show();
  }

  private async signOut(): Promise<void> {
    if (!this.s.account.signedIn) {
      void vscode.window.showInformationMessage(
        'Nullify: you are not signed in.',
      );
      return;
    }
    try {
      await this.s.cli.run(
        ['auth', 'logout', flag('host', this.s.account.host)],
        { cwd: os.homedir() },
      );
    } catch (err) {
      this.s.showError('sign-out failed', err);
    }
    await this.refresh();
  }

  private async changeHost(): Promise<void> {
    const host = await vscode.window.showInputBox({
      prompt: 'Switch to this Nullify instance (you sign in if needed)',
      ignoreFocusOut: true,
      validateInput: (v) =>
        isValidHost(v) ? undefined : 'Enter a host such as acme.nullify.ai',
    });
    if (!host) {
      return;
    }
    try {
      await this.s.cli.run(['auth', 'switch', flag('host', host.trim())], {
        cwd: os.homedir(),
      });
      await this.refresh();
    } catch (err) {
      if (
        err instanceof CliError &&
        (err.kind === 'auth' || err.kind === 'failed')
      ) {
        await this.signIn();
        return;
      }
      this.s.showError('could not switch the host', err);
    }
  }

  private async menu(): Promise<void> {
    const choice = await vscode.window.showQuickPick(
      [
        { label: '$(sign-out) Sign out', command: ACCOUNT_COMMANDS.signOut },
        {
          label: '$(arrow-swap) Change host',
          command: ACCOUNT_COMMANDS.changeHost,
        },
        {
          label: '$(comment-discussion) Open Nullify chat',
          command: 'nullify.openChat',
        },
      ],
      { placeHolder: `Nullify: ${this.s.account.host}` },
    );
    if (choice) {
      await vscode.commands.executeCommand(choice.command);
    }
  }
}
