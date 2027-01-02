import { stat } from 'fs/promises';
import { homedir } from 'os';
import * as path from 'path';
import * as vscode from 'vscode';

import { AccountController } from './account-ui';
import { FindingActions } from './actions-ui';
import { AgentSetup } from './agents-ui';
import { Bridge } from './bridge-ui';
import { Chat } from './chat-ui';
import {
  ownerRepoKey,
  parseOpenFindingUri,
  parseOpenPromptUri,
  resolveFilePath,
  resolveTarget,
  type OpenFindingRequest,
} from './deeplink';
import { Diagnostics } from './diagnostics-ui';
import { DiffReviewer } from './diff-ui';
import { PackageExceptions } from './exceptions-ui';
import { McpOffer, userDataDir } from './mcp-ui';
import { Reviews } from './review-ui';
import { Services } from './services';
import { StagedChecks } from './staged-ui';
import { runCliTask } from './task-ui';
import { truncate } from './text';
import { DependenciesView, FindingsView, ThreatsView } from './views-ui';

// PENDING_JUMP_TTL_MS bounds how long a cross-window deferred jump stays
// valid: long enough for a new window to start, short enough that a stale
// jump cannot fire on a later open of the same folder.
const PENDING_JUMP_TTL_MS = 60_000;

let BRIDGE: Bridge | undefined;

async function developerFirewall(s: Services): Promise<void> {
  if (!vscode.workspace.isTrusted) return;
  const choice = await vscode.window.showQuickPick(
    [
      { label: 'Check routing and policy', args: ['doctor', '--no-cache'] },
      { label: 'Preview setup', args: ['setup', '--dry-run'] },
      { label: 'Set up Git and package launchers', args: ['setup'] },
      { label: 'Test protection with a canary', args: ['test', '--no-cache'] },
    ],
    {
      title: 'Developer firewall',
      placeHolder:
        'Setup asks before editing your shell profile. Restart your editor after setup.',
    },
  );
  if (!choice || !vscode.workspace.isTrusted) return;
  await runCliTask(
    s,
    'Developer firewall',
    choice.label,
    ['firewall', ...choice.args],
    homedir(),
  );
}

export function activate(context: vscode.ExtensionContext): void {
  const s = new Services();
  const diffs = new DiffReviewer();
  const exceptions = new PackageExceptions(s);
  const diagnostics = new Diagnostics(s, exceptions);
  const staged = new StagedChecks(
    s,
    diagnostics,
    exceptions,
    context.globalState,
  );
  const reviews = new Reviews(s);
  const account = new AccountController(s);
  const actions = new FindingActions(s, diagnostics, diffs);
  const version = String(
    (context.extension.packageJSON as { version?: unknown }).version ?? '0.0.0',
  );
  const bridge = new Bridge(s, diffs, version);
  BRIDGE = bridge;
  const mcp = new McpOffer(s, userDataDir(context.globalStorageUri), version);
  const agents = new AgentSetup(s, context.globalState, () => mcp.refresh());
  const chat = new Chat(s, () => bridge.running());
  const findingsView = new FindingsView(s);
  const depsView = new DependenciesView(s);
  const threatsView = new ThreatsView(s);
  context.subscriptions.push(
    s,
    diffs,
    diagnostics,
    staged,
    reviews,
    account,
    bridge,
    chat,
    mcp,
  );

  void s.workspaces.init().then(() => consumePendingJumps(s));
  context.subscriptions.push(
    vscode.workspace.onDidChangeWorkspaceFolders((e) => {
      void s.workspaces.applyFolderChange(e.added, e.removed);
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      void s.workspaces.init().then(() => {
        for (const doc of vscode.workspace.textDocuments) {
          void diagnostics.showFindings(doc);
        }
        findingsView.refreshView();
      });
    }),
    s.onDidChangeAccount((a) => {
      diagnostics.clearAll();
      if (a.signedIn) {
        for (const doc of vscode.workspace.textDocuments) {
          void diagnostics.showFindings(doc);
        }
      }
    }),
    vscode.window.onDidChangeActiveTextEditor(() => findingsView.refreshView()),
  );

  exceptions.register(context);
  agents.register(context);
  reviews.register(context);
  staged.register(context);
  mcp.register(context);
  account.register(context);
  diagnostics.register(context);
  actions.register(context);

  context.subscriptions.push(
    vscode.window.registerTreeDataProvider('nullify.findings', findingsView),
    vscode.window.registerTreeDataProvider('nullify.dependencies', depsView),
    vscode.window.registerTreeDataProvider('nullify.threats', threatsView),
    vscode.window.registerUriHandler({
      handleUri: (uri) => void handleUri(s, chat, uri),
    }),
    vscode.commands.registerCommand('nullify.developerFirewall', () =>
      developerFirewall(s),
    ),
    // The editor does not tick a step whose context was already true when it
    // loaded the walkthrough, so walkthroughOpen turns true after that.
    vscode.commands.registerCommand('nullify.getStarted', async () => {
      await vscode.commands.executeCommand(
        'workbench.action.openWalkthrough',
        `${context.extension.id}#nullify.getStarted`,
        false,
      );
      await vscode.commands.executeCommand(
        'setContext',
        'nullify.walkthroughOpen',
        true,
      );
    }),
    vscode.commands.registerCommand('nullify.scanCurrentFile', () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (doc) {
        void diagnostics.run(doc);
      }
    }),
    vscode.commands.registerCommand('nullify.refreshFindings', async () => {
      depsView.reset();
      threatsView.reset();
      await findingsView.reload();
    }),
    vscode.commands.registerCommand('nullify.filterFindings', () =>
      findingsView.pickFilter(),
    ),
    vscode.commands.registerCommand('nullify.openChat', () => chat.open()),
    vscode.commands.registerCommand('nullify.addSelectionToChat', () =>
      chat.addSelection(),
    ),
    vscode.commands.registerCommand('nullify.diff.accept', (uri?: vscode.Uri) =>
      diffs.decide(true, uri),
    ),
    vscode.commands.registerCommand('nullify.diff.reject', (uri?: vscode.Uri) =>
      diffs.decide(false, uri),
    ),
  );

  void bridge.sync();
}

export async function deactivate(): Promise<void> {
  await BRIDGE?.stop();
}

// --- Deeplinks ----------------------------------------------------------------

// handleUri services vscode://nullify.nullify-vscode/openFinding and /open.
// The URI is reachable from any web page, so every parameter is hostile:
// openFinding only opens a file inside a matched repository, and open shows
// the prompt to the user and starts the chat only when they confirm.
async function handleUri(
  s: Services,
  chat: Chat,
  uri: vscode.Uri,
): Promise<void> {
  const prompt = parseOpenPromptUri(uri.path, uri.query);
  if (prompt) {
    await openChatFromLink(chat, prompt.prompt);
    return;
  }
  const req = parseOpenFindingUri(uri.path, uri.query);
  if (!req) {
    s.log(`rejected a link: ${truncate(uri.path, 100)}`);
    void vscode.window.showWarningMessage('Nullify: the link is not valid.');
    return;
  }
  await s.workspaces.ready();
  const repo = resolveTarget(s.workspaces.repos(), req);
  if (!repo) {
    await offerKnownCheckout(s, req);
    return;
  }
  const abs = resolveFilePath(repo.root, req.path);
  if (!abs) {
    s.log(`link path leaves the repository: ${truncate(req.path, 200)}`);
    void vscode.window.showWarningMessage('Nullify: the link is not valid.');
    return;
  }
  await openAtRange(s, abs, req);
}

async function openChatFromLink(chat: Chat, prompt: string): Promise<void> {
  const start = 'Start Chat';
  const choice = await vscode.window.showWarningMessage(
    prompt === ''
      ? 'A link wants to start the Nullify chat.'
      : 'A link wants to start the Nullify chat with this prompt. Read all of it before you continue.',
    { modal: true, detail: prompt === '' ? undefined : prompt },
    start,
  );
  if (choice !== start) {
    return;
  }
  await (prompt === '' ? chat.open() : chat.open(prompt));
}

// offerKnownCheckout is the miss path: the repository is not open in this
// window, so it offers a known checkout from the machine-wide registry and
// parks the jump for the new window.
async function offerKnownCheckout(
  s: Services,
  req: OpenFindingRequest,
): Promise<void> {
  const key = ownerRepoKey(req.owner, req.repo);
  const roots: string[] = [];
  for (const r of await s.registry.lookupRepo(key)) {
    if (await pathExists(r.root)) {
      roots.push(r.root);
    }
  }
  if (roots.length === 0) {
    void vscode.window.showInformationMessage(
      `Nullify: ${key} is not open and no local checkout is known.`,
    );
    return;
  }
  let root: string | undefined;
  if (roots.length === 1) {
    const open = 'Open in New Window';
    root =
      (await vscode.window.showInformationMessage(
        `Nullify: open ${key} in a new window?`,
        open,
      )) === open
        ? roots[0]
        : undefined;
  } else {
    root = await vscode.window.showQuickPick(roots, {
      placeHolder: `Open ${key} in a new window`,
    });
  }
  if (!root) {
    return;
  }
  await s.registry.setPendingJump({
    root,
    path: req.path,
    startLine: req.startLine,
    endLine: req.endLine,
    startColumn: req.startColumn,
    endColumn: req.endColumn,
    expiresAt: Date.now() + PENDING_JUMP_TTL_MS,
  });
  await vscode.commands.executeCommand(
    'vscode.openFolder',
    vscode.Uri.file(root),
    { forceNewWindow: true },
  );
}

async function consumePendingJumps(s: Services): Promise<void> {
  const seen = new Set<string>();
  for (const repo of s.workspaces.repos()) {
    if (seen.has(repo.root)) {
      continue;
    }
    seen.add(repo.root);
    try {
      const jump = await s.registry.takePendingJump(repo.root);
      if (!jump) {
        continue;
      }
      const abs = resolveFilePath(repo.root, jump.path);
      if (!abs) {
        s.log(
          `pending jump path leaves the repository: ${truncate(jump.path, 200)}`,
        );
        continue;
      }
      await openAtRange(s, abs, jump);
    } catch (err) {
      s.log(`could not use the pending jump: ${String(err)}`);
    }
  }
}

interface LineSelection {
  readonly startLine?: number;
  readonly endLine?: number;
  readonly startColumn?: number;
  readonly endColumn?: number;
}

async function openAtRange(
  s: Services,
  absPath: string,
  sel: LineSelection,
): Promise<void> {
  try {
    const doc = await vscode.workspace.openTextDocument(absPath);
    await vscode.window.showTextDocument(doc, {
      selection: selectionRange(doc, sel),
    });
  } catch (err) {
    s.log(`could not open ${absPath}: ${String(err)}`);
    void vscode.window.showWarningMessage(
      `Nullify: could not open ${path.basename(absPath)}.`,
    );
  }
}

function selectionRange(
  doc: vscode.TextDocument,
  sel: LineSelection,
): vscode.Range {
  if (sel.startLine === undefined) {
    return new vscode.Range(0, 0, 0, 0);
  }
  const clamp = (l: number): number =>
    Math.min(Math.max(0, l), Math.max(0, doc.lineCount - 1));
  const startLine = clamp(sel.startLine - 1);
  const endLine = clamp(
    Math.max(sel.endLine ?? sel.startLine, sel.startLine) - 1,
  );
  const startCol = sel.startColumn ?? 0;
  const endCol = sel.endColumn ?? 0;
  if (startCol <= 0 && endCol <= 0) {
    return doc.lineAt(startLine).range;
  }
  const endChar = endCol > 0 ? endCol : doc.lineAt(endLine).range.end.character;
  return new vscode.Range(
    startLine,
    Math.max(0, startCol - 1),
    endLine,
    endChar,
  );
}

async function pathExists(p: string): Promise<boolean> {
  try {
    await stat(p);
    return true;
  } catch {
    return false;
  }
}
