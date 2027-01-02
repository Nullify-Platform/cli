import { execFile } from 'child_process';
import * as path from 'path';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

// GIT_TIMEOUT_MS bounds each git invocation so a hung repo can't stall resolve.
const GIT_TIMEOUT_MS = 2000;

// --- Remote parsing (pure, no vscode dependency) -------------------------

export type Provider = 'github' | 'gitlab' | 'bitbucket' | 'unknown';

export interface RemoteInfo {
  readonly provider: Provider;
  readonly host: string;
  readonly owner: string;
  readonly repo: string;
}

// parseRemote extracts host + owner/repo from an https, scp-style, or ssh://
// git remote URL. Returns undefined when the URL has no host + owner/repo shape.
export function parseRemote(url: string): RemoteInfo | undefined {
  const trimmed = url.trim();
  if (trimmed === '') {
    return undefined;
  }
  const host = parseHost(trimmed);
  if (host === '') {
    return undefined;
  }
  // Match owner/repo only within the path portion (after the host), so the
  // host itself can never be captured as the owner. Requires at least two
  // path segments — a host-root repo (no owner) yields undefined.
  const path = pathAfterHost(trimmed, host);
  const m = path.match(/(?:^|\/)([^/]+)\/([^/]+?)(?:\.git)?\/?$/);
  if (!m) {
    return undefined;
  }
  return {
    provider: providerFromHost(host),
    host,
    owner: m[1] ?? '',
    repo: m[2] ?? '',
  };
}

export function ownerRepo(r: RemoteInfo): string {
  return `${r.owner}/${r.repo}`;
}

function parseHost(url: string): string {
  // scp-style: git@host:owner/repo(.git)
  const scp = url.match(/^[^/@]+@([^:/]+):/);
  if (scp) {
    return scp[1] ?? '';
  }
  // https:// or ssh:// — strip scheme, userinfo, port, then take up to first /.
  const scheme = url.match(/^[a-z]+:\/\/(.+)$/i);
  if (scheme) {
    const afterUser = (scheme[1] ?? '').replace(/^[^/@]+@/, '');
    return (afterUser.split('/')[0] ?? '').split(':')[0] ?? '';
  }
  return '';
}

// pathAfterHost returns the path portion of a git remote URL — everything
// following the first occurrence of the host. Both scp (`host:owner/repo`) and
// url (`scheme://host/owner/repo`) forms delimit host from path by `:` or `/`.
function pathAfterHost(url: string, host: string): string {
  const idx = url.indexOf(host);
  if (idx < 0) {
    return url;
  }
  return url.slice(idx + host.length).replace(/^[:/]+/, '');
}

function providerFromHost(host: string): Provider {
  const h = host.toLowerCase();
  if (matchesHost(h, 'github.com')) {
    return 'github';
  }
  if (matchesHost(h, 'gitlab.com')) {
    return 'gitlab';
  }
  if (matchesHost(h, 'bitbucket.org')) {
    return 'bitbucket';
  }
  return 'unknown';
}

// matchesHost is an exact or subdomain match, so a self-hosted host that merely
// contains a provider name (githubcorp.example.com) is not misclassified.
function matchesHost(host: string, saas: string): boolean {
  return host === saas || host.endsWith(`.${saas}`);
}

// --- WorkspaceMap component ----------------------------------------------

// UriLike / WorkspaceFolderLike are the minimal structural shapes we need from
// vscode.Uri / vscode.WorkspaceFolder, so the component is unit-testable
// without a vscode harness. Real vscode types satisfy them structurally.
export interface UriLike {
  readonly fsPath: string;
  toString(): string;
}

export interface WorkspaceFolderLike {
  readonly uri: UriLike;
}

// WorkspaceRepo is the immutable mapping of one open workspace folder to its
// git repo. Empty remoteUrl/ownerRepo (provider "unknown") means the folder is
// a repo with no resolvable remote — never an error.
export interface WorkspaceRepo {
  readonly folderUri: string;
  readonly root: string;
  readonly remoteUrl: string;
  readonly provider: Provider;
  readonly owner: string;
  readonly repo: string;
  readonly ownerRepo: string;
}

// GitRunner runs a git subcommand in cwd and returns trimmed stdout. Injected
// so tests supply a fake and never shell out.
export type GitRunner = (args: string[], cwd: string) => Promise<string>;

// FolderProvider yields the currently-open workspace folders. Injected so tests
// avoid the vscode global; production passes a thunk over
// vscode.workspace.workspaceFolders.
export type FolderProvider = () => readonly WorkspaceFolderLike[];

// RepoRecorder is notified whenever a folder resolves to a repo with a
// non-empty ownerRepo. Injected so the map stays decoupled from the
// cross-window registry; production passes a fire-and-forget thunk over
// Registry.recordRepo, tests inject a fake. Failures are swallowed — a
// recorder problem must never break folder resolution.
export type RepoRecorder = (ownerRepo: string, root: string) => void;

const defaultGitRunner: GitRunner = async (args, cwd) => {
  const res = await execFileAsync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout: GIT_TIMEOUT_MS,
  });
  return res.stdout.trim();
};

// WorkspaceMap models the user's open workspace folders → their repos. It
// resolves once at init, rebuilds on folder changes, and is queried per scan.
// The backing map is replaced wholesale on every change, never mutated.
export class WorkspaceMap {
  private entries: ReadonlyMap<string, WorkspaceRepo> = new Map();
  private initialized: Promise<void> = Promise.resolve();

  constructor(
    private readonly git: GitRunner = defaultGitRunner,
    private readonly folders: FolderProvider = () => [],
    private readonly record: RepoRecorder = () => {},
  ) {}

  // init resolves every currently-open folder. Safe to call once at activate.
  // The returned promise is also exposed via ready() so callers can gate the
  // first scan on it without blocking activation.
  init(): Promise<void> {
    this.initialized = (async () => {
      const resolved = await this.resolveFolders(this.folders());
      this.entries = new Map(resolved.map((r) => [r.folderUri, r]));
    })();
    return this.initialized;
  }

  // ready resolves once the initial folder resolution has completed. A scan
  // that awaits this never sees a transiently empty map on activation.
  ready(): Promise<void> {
    return this.initialized;
  }

  // applyFolderChange re-resolves added folders and drops removed ones,
  // producing a fresh map. Wire to vscode.workspace.onDidChangeWorkspaceFolders.
  async applyFolderChange(
    added: readonly WorkspaceFolderLike[],
    removed: readonly WorkspaceFolderLike[],
  ): Promise<void> {
    const next = new Map(this.entries);
    for (const f of removed) {
      next.delete(f.uri.fsPath);
    }
    for (const r of await this.resolveFolders(added)) {
      next.set(r.folderUri, r);
    }
    this.entries = next;
  }

  // resolve returns the repo owning docUri, or undefined if the file lies
  // outside every open folder. The closest folder wins: longer folderUri first
  // (the folder nearest the file), then longer root — so multi-root folders
  // sharing one git root still resolve deterministically to the nearest folder.
  resolve(docUri: UriLike): WorkspaceRepo | undefined {
    const file = docUri.fsPath;
    let best: WorkspaceRepo | undefined;
    for (const repo of this.entries.values()) {
      if (!isWithin(repo.folderUri, file)) {
        continue;
      }
      if (!best || isCloser(repo, best)) {
        best = repo;
      }
    }
    return best;
  }

  // repos enumerates the current folder→repo entries as a fresh array, so
  // callers (the deeplink handler) can scan for a target without ever holding
  // a reference to the map's internal state.
  repos(): readonly WorkspaceRepo[] {
    return [...this.entries.values()];
  }

  // relativePath returns docUri relative to the repo root (falls back to the
  // basename for a file that is not actually under the root).
  relativePath(docUri: UriLike, repo: WorkspaceRepo): string {
    const rel = path.relative(repo.root, docUri.fsPath);
    if (rel === '' || rel.startsWith('..')) {
      return path.basename(docUri.fsPath);
    }
    return rel;
  }

  private async resolveFolders(
    folders: readonly WorkspaceFolderLike[],
  ): Promise<WorkspaceRepo[]> {
    return Promise.all(folders.map((f) => this.resolveFolder(f)));
  }

  private async resolveFolder(
    folder: WorkspaceFolderLike,
  ): Promise<WorkspaceRepo> {
    const dir = folder.uri.fsPath;
    const root =
      (await this.tryGit(['rev-parse', '--show-toplevel'], dir)) || dir;
    const remoteUrl = await this.tryGit(
      ['config', '--get', 'remote.origin.url'],
      root,
    );
    const info = remoteUrl ? parseRemote(remoteUrl) : undefined;
    if (info) {
      try {
        this.record(ownerRepo(info), root);
      } catch {
        // advisory only — never let a recorder failure break resolution
      }
    }
    return {
      folderUri: dir,
      root,
      remoteUrl,
      provider: info?.provider ?? 'unknown',
      owner: info?.owner ?? '',
      repo: info?.repo ?? '',
      ownerRepo: info ? ownerRepo(info) : '',
    };
  }

  // tryGit runs git and returns trimmed stdout, or "" on any failure — a folder
  // that is not a git repo or has no remote is a valid, non-error outcome.
  private async tryGit(args: string[], cwd: string): Promise<string> {
    try {
      return (await this.git(args, cwd)).trim();
    } catch {
      return '';
    }
  }
}

// isCloser reports whether candidate is a tighter match for a file than best:
// the folder nearest the file (longest folderUri) wins, with root length as a
// deterministic tiebreak when two folders share a git root.
function isCloser(candidate: WorkspaceRepo, best: WorkspaceRepo): boolean {
  if (candidate.folderUri.length !== best.folderUri.length) {
    return candidate.folderUri.length > best.folderUri.length;
  }
  return candidate.root.length > best.root.length;
}

function isWithin(dir: string, file: string): boolean {
  if (file === dir) {
    return true;
  }
  const rel = path.relative(dir, file);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}
