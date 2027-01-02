import * as path from 'path';
import * as vscode from 'vscode';

import { COMMANDS } from './actions-ui';
import { describeError, flag } from './cli';
import {
  applyFilter,
  DEFAULT_FILTER,
  PRIORITIES,
  priorityLabel,
  typeLabels,
  type FindingFilter,
  type NullifyFinding,
  type Priority,
} from './findings';
import { manifestKind, parseManifest, type Dependency } from './manifests';
import {
  BATCH_ARGS,
  batchRequest,
  MAX_BATCH,
  verdicts,
  type PackageVerdict,
} from './packages';
import { findingHover } from './presentation';
import { Services } from './services';
import { safeLine, truncate } from './text';
import { parseScans, parseThreats, threatAffects } from './threats';

// The Nullify activity bar views: this repository's findings by priority,
// its dependencies with their package check, and threats and pentests.
// Every list is bounded.

const MAX_PER_GROUP = 200;
const MAX_MANIFESTS = 30;
const MAX_THREATS = 100;
const MAX_SCANS = 10;
const MANIFEST_GLOB =
  '**/{package.json,requirements*.txt,pyproject.toml,go.mod,Cargo.toml}';
const MANIFEST_EXCLUDE =
  '**/{node_modules,vendor,.venv,venv,target,dist,build,.git}/**';

function info(label: string, icon = 'info'): vscode.TreeItem {
  const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
  item.iconPath = new vscode.ThemeIcon(icon);
  return item;
}

function priorityIcon(p: Priority): vscode.ThemeIcon {
  switch (p) {
    case 'URGENT':
      return new vscode.ThemeIcon(
        'error',
        new vscode.ThemeColor('problemsErrorIcon.foreground'),
      );
    case 'IMPORTANT':
      return new vscode.ThemeIcon(
        'warning',
        new vscode.ThemeColor('problemsErrorIcon.foreground'),
      );
    case 'MEDIUM':
      return new vscode.ThemeIcon(
        'warning',
        new vscode.ThemeColor('problemsWarningIcon.foreground'),
      );
    default:
      return new vscode.ThemeIcon('info');
  }
}

function untrusted(md: string): vscode.MarkdownString {
  const m = new vscode.MarkdownString(md);
  m.isTrusted = false;
  m.supportHtml = false;
  return m;
}

// --- Findings ---------------------------------------------------------------

type FindingNode =
  | { kind: 'group'; priority: Priority; findings: NullifyFinding[] }
  | { kind: 'finding'; finding: NullifyFinding }
  | { kind: 'info'; item: vscode.TreeItem };

export class FindingsView implements vscode.TreeDataProvider<FindingNode> {
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private filter: FindingFilter = DEFAULT_FILTER;
  private error = '';
  private loading = false;

  constructor(private readonly s: Services) {
    s.store.onChange(() => this.emitter.fire());
    s.onDidChangeAccount(() => this.emitter.fire());
  }

  refreshView(): void {
    this.emitter.fire();
  }

  async reload(): Promise<void> {
    const repo = await this.s.activeRepo();
    if (!repo?.ownerRepo || !this.s.account.signedIn) {
      this.emitter.fire();
      return;
    }
    this.loading = true;
    this.error = '';
    this.emitter.fire();
    try {
      await this.s.store.load(repo.ownerRepo, repo.root, true);
    } catch (err) {
      this.error = describeError(err);
    } finally {
      this.loading = false;
      this.emitter.fire();
    }
  }

  async pickFilter(): Promise<void> {
    const prio = await vscode.window.showQuickPick(
      PRIORITIES.map((p) => ({
        label: priorityLabel(p),
        p,
        picked: this.filter.priorities.includes(p),
      })),
      { canPickMany: true, placeHolder: 'Show these priorities' },
    );
    if (!prio) {
      return;
    }
    const types = await vscode.window.showQuickPick(
      typeLabels().map((t) => ({
        label: t.label,
        slug: t.slug,
        picked: this.filter.types.includes(t.slug),
      })),
      {
        canPickMany: true,
        placeHolder:
          'Show these finding types (none selected shows every type)',
      },
    );
    if (!types) {
      return;
    }
    this.filter = {
      priorities: prio.map((x) => x.p),
      types: types.map((t) => t.slug),
    };
    this.emitter.fire();
  }

  getTreeItem(node: FindingNode): vscode.TreeItem {
    if (node.kind === 'info') {
      return node.item;
    }
    if (node.kind === 'group') {
      const item = new vscode.TreeItem(
        `${node.priority === 'UNKNOWN' ? 'Not triaged' : priorityLabel(node.priority)} (${node.findings.length})`,
        node.priority === 'URGENT' || node.priority === 'IMPORTANT'
          ? vscode.TreeItemCollapsibleState.Expanded
          : vscode.TreeItemCollapsibleState.Collapsed,
      );
      item.iconPath = priorityIcon(node.priority);
      return item;
    }
    const f = node.finding;
    const item = new vscode.TreeItem(
      f.title,
      vscode.TreeItemCollapsibleState.None,
    );
    item.description = f.path
      ? `${f.path}${f.startLine ? `:${f.startLine}` : ''}`
      : f.typeLabel;
    item.tooltip = untrusted(findingHover(f));
    item.contextValue = 'nullifyFinding';
    item.iconPath = priorityIcon(f.priority);
    item.command = {
      title: 'Go to finding',
      command: COMMANDS.goTo,
      arguments: [f.id],
    };
    return item;
  }

  async getChildren(node?: FindingNode): Promise<FindingNode[]> {
    if (node?.kind === 'group') {
      const shown: FindingNode[] = node.findings
        .slice(0, MAX_PER_GROUP)
        .map((f) => ({ kind: 'finding', finding: f }));
      if (node.findings.length > MAX_PER_GROUP) {
        shown.push({
          kind: 'info',
          item: info(`${node.findings.length - MAX_PER_GROUP} more in Nullify`),
        });
      }
      return shown;
    }
    if (node) {
      return [];
    }
    if (!this.s.account.signedIn) {
      return [];
    }
    if (!vscode.workspace.isTrusted) {
      return [
        {
          kind: 'info',
          item: info('Trust this workspace to see its findings.', 'shield'),
        },
      ];
    }
    const repo = await this.s.activeRepo();
    if (!repo?.ownerRepo) {
      return [
        {
          kind: 'info',
          item: info(
            'Open a git repository with a remote to see its findings.',
          ),
        },
      ];
    }
    if (this.loading) {
      return [
        { kind: 'info', item: info('Loading findings…', 'loading~spin') },
      ];
    }
    if (this.error) {
      return [{ kind: 'info', item: info(truncate(this.error, 200), 'error') }];
    }
    const entry = this.s.store.get(repo.ownerRepo);
    if (!entry) {
      void this.reload();
      return [
        { kind: 'info', item: info('Loading findings…', 'loading~spin') },
      ];
    }
    const list = applyFilter(entry.page.findings, this.filter);
    const groups: FindingNode[] = [];
    for (const p of PRIORITIES) {
      const findings = list.filter((f) => f.priority === p);
      if (findings.length > 0) {
        groups.push({ kind: 'group', priority: p, findings });
      }
    }
    if (entry.page.truncated) {
      groups.push({
        kind: 'info',
        item: info(
          `Showing ${entry.page.findings.length} of ${entry.page.total}. Raise nullify.findingsLimit to read more.`,
        ),
      });
    }
    if (groups.length === 0) {
      groups.push({
        kind: 'info',
        item: info(
          `No open findings match the filter in ${safeLine(repo.ownerRepo)}.`,
          'pass',
        ),
      });
    }
    return groups;
  }
}

// --- Dependencies -----------------------------------------------------------

type DepNode =
  | { kind: 'manifest'; rel: string; verdicts: PackageVerdict[] }
  | { kind: 'dep'; verdict: PackageVerdict; uri: vscode.Uri }
  | { kind: 'info'; item: vscode.TreeItem };

const VERDICT_ICON: Record<
  PackageVerdict['kind'],
  [string, string | undefined]
> = {
  'policy-denied': ['error', 'problemsErrorIcon.foreground'],
  malicious: ['error', 'problemsErrorIcon.foreground'],
  vulnerable: ['warning', 'problemsWarningIcon.foreground'],
  suspicious: ['warning', 'problemsWarningIcon.foreground'],
  identity: ['warning', 'problemsWarningIcon.foreground'],
  allowlisted: ['pass', undefined],
  pending: ['loading~spin', undefined],
  unknown: ['question', undefined],
  clean: ['pass-filled', 'testing.iconPassed'],
  unchecked: ['circle-slash', undefined],
};

export class DependenciesView implements vscode.TreeDataProvider<DepNode> {
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private nodes: DepNode[] | undefined;
  private uris = new Map<string, vscode.Uri>();
  private loading: Promise<void> | undefined;

  constructor(private readonly s: Services) {
    s.onDidChangeAccount(() => this.reset());
  }

  reset(): void {
    this.nodes = undefined;
    this.emitter.fire();
  }

  getTreeItem(node: DepNode): vscode.TreeItem {
    if (node.kind === 'info') {
      return node.item;
    }
    if (node.kind === 'manifest') {
      const bad = node.verdicts.filter(
        (v) => v.level === 0 || v.level === 1,
      ).length;
      const item = new vscode.TreeItem(
        node.rel,
        vscode.TreeItemCollapsibleState.Collapsed,
      );
      item.description = `${node.verdicts.length} packages${bad ? `, ${bad} need attention` : ''}`;
      item.iconPath = new vscode.ThemeIcon('package');
      return item;
    }
    const v = node.verdict;
    const item = new vscode.TreeItem(
      v.dependency.name,
      vscode.TreeItemCollapsibleState.None,
    );
    item.description = `${v.dependency.version ?? v.dependency.spec}`;
    const [icon, color] = VERDICT_ICON[v.kind];
    item.iconPath = new vscode.ThemeIcon(
      icon,
      color ? new vscode.ThemeColor(color) : undefined,
    );
    item.tooltip = [v.message, ...v.advisories].join('\n');
    item.command = {
      title: 'Open manifest',
      command: 'vscode.open',
      arguments: [
        node.uri,
        {
          selection: new vscode.Range(
            v.dependency.line - 1,
            0,
            v.dependency.line - 1,
            0,
          ),
        },
      ],
    };
    return item;
  }

  async getChildren(node?: DepNode): Promise<DepNode[]> {
    if (node?.kind === 'manifest') {
      const uri = this.uris.get(node.rel);
      return uri
        ? [...node.verdicts]
            .sort(
              (a, b) =>
                (a.level ?? 9) - (b.level ?? 9) ||
                a.dependency.name.localeCompare(b.dependency.name),
            )
            .map((verdict) => ({ kind: 'dep', verdict, uri }))
        : [];
    }
    if (node) {
      return [];
    }
    if (!this.s.account.signedIn) {
      return [
        { kind: 'info', item: info('Sign in to check your dependencies.') },
      ];
    }
    if (!vscode.workspace.isTrusted) {
      return [
        {
          kind: 'info',
          item: info(
            'Trust this workspace to check its dependencies.',
            'shield',
          ),
        },
      ];
    }
    if (!this.nodes) {
      this.loading ??= this.load().finally(() => {
        this.loading = undefined;
        this.emitter.fire();
      });
      return [
        { kind: 'info', item: info('Checking dependencies…', 'loading~spin') },
      ];
    }
    return this.nodes;
  }

  private async load(): Promise<void> {
    const repo = await this.s.activeRepo();
    if (!repo) {
      this.nodes = [
        {
          kind: 'info',
          item: info('Open a git repository to check its dependencies.'),
        },
      ];
      return;
    }
    const files = await vscode.workspace.findFiles(
      new vscode.RelativePattern(repo.root, MANIFEST_GLOB),
      new vscode.RelativePattern(repo.root, MANIFEST_EXCLUDE),
      MAX_MANIFESTS,
    );
    const perFile: { rel: string; uri: vscode.Uri; deps: Dependency[] }[] = [];
    let budget = MAX_BATCH;
    for (const uri of files.sort((a, b) => a.fsPath.localeCompare(b.fsPath))) {
      const kind = manifestKind(uri.fsPath);
      if (!kind) {
        continue;
      }
      const text = Buffer.from(
        await vscode.workspace.fs.readFile(uri),
      ).toString('utf8');
      const deps = parseManifest(kind, text).slice(0, Math.max(0, budget));
      budget -= deps.filter((d) => d.version).length;
      perFile.push({
        rel: path.relative(repo.root, uri.fsPath).split(path.sep).join('/'),
        uri,
        deps,
      });
    }
    const all = perFile.flatMap((f) => f.deps);
    if (all.length === 0) {
      this.nodes = [
        {
          kind: 'info',
          item: info('No supported dependency manifests found.'),
        },
      ];
      return;
    }
    try {
      const { body, asked } = batchRequest(all);
      const data = asked.length
        ? await this.s.cli.json([...BATCH_ARGS], {
            cwd: repo.root,
            stdin: body,
            timeoutMs: 90_000,
          })
        : { results: [] };
      this.uris = new Map(perFile.map((f) => [f.rel, f.uri]));
      this.nodes = perFile
        .filter((f) => f.deps.length > 0)
        .map((f) => ({
          kind: 'manifest',
          rel: f.rel,
          verdicts: verdicts(f.deps, data),
        }));
      if (budget <= 0) {
        this.nodes.push({
          kind: 'info',
          item: info(`Checked the first ${MAX_BATCH} packages.`),
        });
      }
    } catch (err) {
      this.nodes = [
        {
          kind: 'info',
          item: info(truncate(describeError(err), 200), 'error'),
        },
      ];
    }
  }
}

// --- Threats and pentests -----------------------------------------------------

type ThreatNode =
  | { kind: 'group'; label: string; items: vscode.TreeItem[] }
  | { kind: 'item'; item: vscode.TreeItem };

export class ThreatsView implements vscode.TreeDataProvider<ThreatNode> {
  private readonly emitter = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.emitter.event;
  private nodes: ThreatNode[] | undefined;
  private loading: Promise<void> | undefined;

  constructor(private readonly s: Services) {
    s.onDidChangeAccount(() => this.reset());
    s.store.onChange(() => this.reset());
  }

  reset(): void {
    this.nodes = undefined;
    this.emitter.fire();
  }

  getTreeItem(node: ThreatNode): vscode.TreeItem {
    if (node.kind === 'item') {
      return node.item;
    }
    const item = new vscode.TreeItem(
      node.label,
      vscode.TreeItemCollapsibleState.Expanded,
    );
    return item;
  }

  async getChildren(node?: ThreatNode): Promise<ThreatNode[]> {
    if (node?.kind === 'group') {
      return node.items.map((item) => ({ kind: 'item', item }));
    }
    if (node) {
      return [];
    }
    if (!this.s.account.signedIn) {
      return [
        { kind: 'item', item: info('Sign in to see threats and pentests.') },
      ];
    }
    if (!this.nodes) {
      this.loading ??= this.load().finally(() => {
        this.loading = undefined;
        this.emitter.fire();
      });
      return [{ kind: 'item', item: info('Loading…', 'loading~spin') }];
    }
    return this.nodes;
  }

  private async load(): Promise<void> {
    const repo = await this.s.activeRepo();
    const cwd = this.s.cwdFor(repo);
    const nodes: ThreatNode[] = [];

    try {
      const data = await this.s.cli.json(
        ['threat', 'list', flag('limit', String(MAX_THREATS)), '-o', 'json'],
        {
          cwd,
          timeoutMs: 60_000,
        },
      );
      const threats = parseThreats(data, MAX_THREATS).filter((t) =>
        repo?.ownerRepo ? threatAffects(t, repo) : false,
      );
      nodes.push({
        kind: 'group',
        label: repo?.ownerRepo
          ? `Threats affecting ${safeLine(repo.ownerRepo)}`
          : 'Threats',
        items: threats.length
          ? threats.map((t) => {
              const item = new vscode.TreeItem(
                truncate(
                  safeLine(t.generalInfo?.title ?? 'Threat investigation'),
                  120,
                ),
              );
              item.description = safeLine(
                [t.generalInfo?.severity, t.status].filter(Boolean).join(', '),
              );
              item.tooltip = truncate(
                safeLine(t.generalInfo?.description ?? ''),
                1000,
              );
              item.iconPath = new vscode.ThemeIcon('bug');
              return item;
            })
          : [
              info(
                repo?.ownerRepo
                  ? 'No threat investigation lists this repository.'
                  : 'Open a repository to match threats.',
                'pass',
              ),
            ],
      });
    } catch (err) {
      nodes.push({
        kind: 'group',
        label: 'Threats',
        items: [info(truncate(describeError(err), 200), 'error')],
      });
    }

    const pentestFindings = repo?.ownerRepo
      ? (this.s.store.get(repo.ownerRepo)?.page.findings ?? [])
          .filter((f) => f.type === 'pentest')
          .slice(0, MAX_PER_GROUP)
      : [];
    nodes.push({
      kind: 'group',
      label: 'Pentest findings in this repository',
      items: pentestFindings.length
        ? pentestFindings.map((f) => {
            const item = new vscode.TreeItem(f.title);
            item.description = priorityLabel(f.priority);
            item.contextValue = 'nullifyFinding';
            item.iconPath = priorityIcon(f.priority);
            item.command = {
              title: 'Explain',
              command: COMMANDS.explain,
              arguments: [f.id],
            };
            return item;
          })
        : [info('No open pentest findings for this repository.', 'pass')],
    });

    try {
      const data = await this.s.cli.json(
        [
          'pentest',
          'list-pentest-scans',
          flag('limit', String(MAX_SCANS)),
          '-o',
          'json',
        ],
        { cwd, timeoutMs: 60_000 },
      );
      const scans = parseScans(data, MAX_SCANS);
      nodes.push({
        kind: 'group',
        label: 'Recent pentests in your organisation',
        items: scans.length
          ? scans.map((sc) => {
              const item = new vscode.TreeItem(
                truncate(safeLine(sc.appName || 'Pentest'), 120),
              );
              const count =
                sc.reportFindingsCount !== undefined
                  ? `, ${sc.reportFindingsCount} findings`
                  : '';
              item.description = safeLine(`${sc.status}${count}`);
              item.tooltip = sc.startTime
                ? `Started ${safeLine(sc.startTime)}`
                : undefined;
              item.iconPath = new vscode.ThemeIcon('beaker');
              return item;
            })
          : [info('No pentests yet.')],
      });
    } catch (err) {
      nodes.push({
        kind: 'group',
        label: 'Recent pentests',
        items: [info(truncate(describeError(err), 200), 'error')],
      });
    }
    this.nodes = nodes;
  }
}
