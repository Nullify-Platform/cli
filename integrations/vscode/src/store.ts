import {
  indexByPath,
  type FindingsPage,
  type NullifyFinding,
} from './findings';

// FindingsStore caches the findings of each repository for a short time and
// shares one in-flight read per repository. It has no vscode import, so its
// caching rules are unit-testable.

export const FINDINGS_TTL_MS = 10 * 60_000;

export type FetchFindings = (
  repo: string,
  root: string,
  signal: AbortSignal,
) => Promise<FindingsPage>;

export interface RepoFindings {
  readonly repo: string;
  readonly fetchedAt: number;
  readonly page: FindingsPage;
  readonly byPath: ReadonlyMap<string, readonly NullifyFinding[]>;
  readonly byId: ReadonlyMap<string, NullifyFinding>;
}

export class FindingsStore {
  private readonly entries = new Map<string, RepoFindings>();
  private readonly inflight = new Map<
    string,
    { promise: Promise<RepoFindings>; abort: AbortController }
  >();
  private readonly listeners = new Set<(repo: string) => void>();

  constructor(
    private readonly fetch: FetchFindings,
    private readonly now: () => number = Date.now,
    private readonly ttlMs: number = FINDINGS_TTL_MS,
  ) {}

  onChange(listener: (repo: string) => void): { dispose(): void } {
    this.listeners.add(listener);
    return { dispose: () => this.listeners.delete(listener) };
  }

  get(repo: string): RepoFindings | undefined {
    return this.entries.get(repo.toLowerCase());
  }

  find(id: string): NullifyFinding | undefined {
    for (const e of this.entries.values()) {
      const f = e.byId.get(id);
      if (f) {
        return f;
      }
    }
    return undefined;
  }

  // load returns the cached findings when they are fresh, and otherwise reads
  // them once, however many callers ask at the same time.
  load(repo: string, root: string, force = false): Promise<RepoFindings> {
    const key = repo.toLowerCase();
    const cached = this.entries.get(key);
    if (!force && cached && this.now() - cached.fetchedAt < this.ttlMs) {
      return Promise.resolve(cached);
    }
    const running = this.inflight.get(key);
    if (running) {
      return running.promise;
    }
    const abort = new AbortController();
    const promise = this.fetch(repo, root, abort.signal)
      .then((page) => {
        const entry: RepoFindings = {
          repo,
          fetchedAt: this.now(),
          page,
          byPath: indexByPath(page.findings),
          byId: new Map(page.findings.map((f) => [f.id, f])),
        };
        this.entries.set(key, entry);
        for (const l of this.listeners) {
          l(repo);
        }
        return entry;
      })
      .finally(() => {
        if (this.inflight.get(key)?.promise === promise) {
          this.inflight.delete(key);
        }
      });
    this.inflight.set(key, { promise, abort });
    return promise;
  }

  // forget drops the cache (sign-out or host change) and cancels reads.
  forget(): void {
    for (const r of this.inflight.values()) {
      r.abort.abort();
    }
    this.inflight.clear();
    this.entries.clear();
    for (const l of this.listeners) {
      l('');
    }
  }
}
