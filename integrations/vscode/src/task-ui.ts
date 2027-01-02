import * as vscode from 'vscode';

import { CliError } from './cli';
import { binaryPath, type Services } from './services';

// runCliTask runs a CLI command that asks its own questions in a terminal.
export async function runCliTask(
  s: Services,
  source: string,
  label: string,
  args: readonly string[],
  cwd: string,
): Promise<void> {
  const cli = binaryPath();
  if (!cli) {
    s.showError(`could not run "${label}"`, new CliError('missing', ''));
    return;
  }
  const task = new vscode.Task(
    { type: 'nullify', action: label },
    vscode.TaskScope.Global,
    label,
    source,
    new vscode.ProcessExecution(cli, [...args], { cwd }),
    [],
  );
  task.presentationOptions = {
    reveal: vscode.TaskRevealKind.Always,
    focus: true,
    close: false,
    panel: vscode.TaskPanelKind.Dedicated,
    clear: true,
  };
  await vscode.tasks.executeTask(task);
}
