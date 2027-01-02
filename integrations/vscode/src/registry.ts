import { randomBytes } from 'crypto';
import { mkdir, readFile, rename, writeFile } from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { z } from 'zod';

// Machine-wide registry of known repo checkouts, backing the cross-window
// deeplink flow: every window records its resolved repos here, so a window
// that receives a deeplink for a repo it doesn't have open can offer to open
// a known checkout in a new window, parking the jump for that window to pick
// up on activation. Node-only (no vscode import); lives in ~/.nullify — the
// same directory the CLI owns for credentials/config.

const REGISTRY_FILENAME = 'ide-workspaces.json';

const MAX_ROOTS_PER_REPO = 5;
const ROOT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const RepoRootSchema = z.object({
  root: z.string(),
  lastSeen: z.number(),
});
export type RepoRoot = z.infer<typeof RepoRootSchema>;

const PendingJumpSchema = z.object({
  root: z.string(),
  path: z.string(),
  startLine: z.number().optional(),
  endLine: z.number().optional(),
  startColumn: z.number().optional(),
  endColumn: z.number().optional(),
  expiresAt: z.number(),
});
export type PendingJump = z.infer<typeof PendingJumpSchema>;

const RegistryFileSchema = z.object({
  version: z.literal(1),
  repos: z.record(z.string(), z.object({ roots: z.array(RepoRootSchema) })),
  pendingJump: PendingJumpSchema.optional(),
});
type RegistryFile = z.infer<typeof RegistryFileSchema>;

const EMPTY_FILE: RegistryFile = { version: 1, repos: {} };

// Clock is injected so tests control lastSeen ordering and TTL expiry
// deterministically.
export type Clock = () => number;

// Registry wraps the shared ide-workspaces.json file. Every operation is a
// whole-file read-modify-write with an atomic replace (tmp file + rename in
// the same directory), so concurrent windows can never observe a torn file.
// There is no cross-process lock, so two windows writing at the same instant
// can lose one update — acceptable for advisory data with consume-once
// semantics rechecked by the reader.
export class Registry {
  private readonly file: string;

  constructor(
    private readonly baseDir: string,
    private readonly now: Clock = Date.now,
  ) {
    this.file = path.join(baseDir, REGISTRY_FILENAME);
  }

  // recordRepo upserts a checkout root for an owner/repo, refreshing its
  // lastSeen and keeping only the most recent MAX_ROOTS_PER_REPO roots.
  async recordRepo(ownerRepo: string, root: string): Promise<void> {
    const key = ownerRepo.toLowerCase();
    const data = await this.read();
    const existing = data.repos[key]?.roots ?? [];
    const roots = [
      { root, lastSeen: this.now() },
      ...existing.filter((r) => r.root !== root),
    ]
      .sort((a, b) => b.lastSeen - a.lastSeen)
      .slice(0, MAX_ROOTS_PER_REPO);
    await this.write({
      ...data,
      repos: { ...data.repos, [key]: { roots } },
    });
  }

  // lookupRepo returns known checkout roots for an owner/repo, most recently
  // seen first, dropping roots not seen within ROOT_TTL_MS.
  async lookupRepo(ownerRepo: string): Promise<readonly RepoRoot[]> {
    const data = await this.read();
    const roots = data.repos[ownerRepo.toLowerCase()]?.roots ?? [];
    const cutoff = this.now() - ROOT_TTL_MS;
    return roots
      .filter((r) => r.lastSeen > cutoff)
      .sort((a, b) => b.lastSeen - a.lastSeen);
  }

  // setPendingJump parks a jump for the window that will open root. A newer
  // jump replaces any previous one — only the latest deeplink click matters.
  async setPendingJump(jump: PendingJump): Promise<void> {
    const data = await this.read();
    await this.write({ ...data, pendingJump: jump });
  }

  // takePendingJump consumes the pending jump for root: it is returned only
  // when the root matches and it has not expired, and any matching jump —
  // expired or not — is cleared so it can never fire twice. A jump for a
  // different root is left untouched for that window to consume. Roots are
  // compared after path.resolve so a trailing-slash or otherwise unnormalized
  // variant cannot silently prevent a legitimate jump from matching.
  async takePendingJump(root: string): Promise<PendingJump | undefined> {
    const data = await this.read();
    const jump = data.pendingJump;
    if (!jump || path.resolve(jump.root) !== path.resolve(root)) {
      return undefined;
    }
    await this.write({ version: data.version, repos: data.repos });
    return jump.expiresAt > this.now() ? jump : undefined;
  }

  // read treats a missing, unreadable, or malformed file as empty — the
  // registry is advisory and must never crash a caller.
  private async read(): Promise<RegistryFile> {
    try {
      const raw = await readFile(this.file, 'utf8');
      const parsed = RegistryFileSchema.safeParse(JSON.parse(raw) as unknown);
      return parsed.success ? parsed.data : EMPTY_FILE;
    } catch {
      return EMPTY_FILE;
    }
  }

  private async write(data: RegistryFile): Promise<void> {
    await mkdir(this.baseDir, { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
    await writeFile(tmp, JSON.stringify(data, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
    await rename(tmp, this.file);
  }
}

// defaultRegistry returns the production registry over ~/.nullify.
export function defaultRegistry(): Registry {
  return new Registry(path.join(os.homedir(), '.nullify'));
}
