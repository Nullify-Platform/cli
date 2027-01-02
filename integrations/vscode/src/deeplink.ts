import * as path from 'path';
import { z } from 'zod';

import { isSafeId } from './cli';
import { safeText } from './text';

// Deeplink parsing and validation for the openFinding and open URI handlers. Pure logic
// with no vscode dependency (mirroring workspace.ts) so it is unit-testable
// without a vscode harness.
//
// SECURITY: these URIs are attacker-reachable — any webpage can render a
// vscode:// link — so every parameter is treated as hostile. Paths are
// confined to the resolved repo root, and nothing from the URI is ever
// executed. openFinding only opens files; open only offers to start the chat
// with a prompt the user reads and confirms first.

// OPEN_FINDING_PATH is the only URI path the handler accepts (case-sensitive).
const OPEN_FINDING_PATH = '/openFinding';

// OpenFindingRequest is the validated payload of an openFinding deeplink.
// Lines/columns are 1-based (platform/SARIF convention), matching the
// coordinates the web platform renders.
export interface OpenFindingRequest {
  readonly owner: string;
  readonly repo: string;
  readonly path: string;
  readonly startLine?: number;
  readonly endLine?: number;
  readonly startColumn?: number;
  readonly endColumn?: number;
  readonly findingId?: string;
}

// positiveInt accepts only a plain decimal integer >= 1 — no signs, floats,
// exponents, or whitespace — because these arrive as hostile URI strings.
const positiveInt = z
  .string()
  .regex(/^[1-9]\d*$/)
  .transform((v) => Number(v))
  .refine((n) => Number.isSafeInteger(n))
  .optional();

// nameSegment forbids '/' so owner and repo can never smuggle extra path
// segments into the owner/repo registry key.
const nameSegment = z
  .string()
  .min(1)
  .max(200)
  .refine((v) => !v.includes('/') && !v.includes('\\'));

const OpenFindingSchema = z.object({
  owner: nameSegment,
  repo: nameSegment,
  path: z.string().max(1024).refine(isSafeRelativePath),
  startLine: positiveInt,
  endLine: positiveInt,
  startColumn: positiveInt,
  endColumn: positiveInt,
  findingId: z.string().refine(isSafeId).optional(),
});

// parseOpenFindingUri validates a URI path + query into an OpenFindingRequest.
// Returns undefined on any mismatch or invalid parameter — the caller logs and
// shows a single warning; no partial requests ever escape.
export function parseOpenFindingUri(
  uriPath: string,
  query: string,
): OpenFindingRequest | undefined {
  if (uriPath !== OPEN_FINDING_PATH) {
    return undefined;
  }
  const params = new URLSearchParams(query);
  const get = (key: string): string | undefined => params.get(key) ?? undefined;
  const parsed = OpenFindingSchema.safeParse({
    owner: get('owner'),
    repo: get('repo'),
    path: get('path'),
    startLine: get('startLine'),
    endLine: get('endLine'),
    startColumn: get('startColumn'),
    endColumn: get('endColumn'),
    findingId: get('findingId'),
  });
  return parsed.success ? parsed.data : undefined;
}

// isSafeRelativePath rejects anything that is not a plain repo-relative file
// path: absolute posix/windows forms (leading /, drive letters, leading
// backslashes/UNC), any `..` segment on either separator, and empty/`.`
// paths. Windows forms are rejected on every platform — a deeplink minted for
// one OS must not become an escape on another.
export function isSafeRelativePath(p: string): boolean {
  if (p === '' || p === '.') {
    return false;
  }
  if (path.posix.isAbsolute(p) || path.win32.isAbsolute(p)) {
    return false;
  }
  // Drive-relative windows paths (C:foo) are not absolute per win32 but still
  // escape the root; reject any drive-letter prefix.
  if (/^[a-zA-Z]:/.test(p)) {
    return false;
  }
  const segments = p.split(/[\\/]/);
  if (segments.some((s) => s === '..')) {
    return false;
  }
  return segments.some((s) => s !== '' && s !== '.');
}

// resolveFilePath joins relPath onto root and verifies containment: the
// result must stay inside root (path.relative back is non-empty, not
// `..`-prefixed, not absolute). Returns undefined on any escape.
export function resolveFilePath(
  root: string,
  relPath: string,
): string | undefined {
  if (!isSafeRelativePath(relPath)) {
    return undefined;
  }
  const joined = path.join(root, relPath);
  const rel = path.relative(root, joined);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    return undefined;
  }
  return joined;
}

// ownerRepoKey is the canonical lowercase owner/repo key shared by target
// matching and the cross-window registry (GitHub names are case-insensitive).
export function ownerRepoKey(owner: string, repo: string): string {
  return `${owner}/${repo}`.toLowerCase();
}

// resolveTarget finds the open workspace repo matching the request's
// owner/repo, case-insensitively. Generic so callers get their own element
// type back (WorkspaceRepo in production, minimal fakes in tests).
export function resolveTarget<T extends { readonly ownerRepo: string }>(
  repos: Iterable<T>,
  req: OpenFindingRequest,
): T | undefined {
  const want = ownerRepoKey(req.owner, req.repo);
  for (const repo of repos) {
    if (repo.ownerRepo.toLowerCase() === want) {
      return repo;
    }
  }
  return undefined;
}

// OPEN_PATH is the URI path of the chat deeplink, as in Claude Code's
// vscode://<extension>/open?prompt=.
const OPEN_PATH = '/open';

// MAX_PROMPT_CHARS keeps a link prompt short enough to show in full in the
// confirmation dialog, so no part of it is hidden from the user.
export const MAX_PROMPT_CHARS = 1000;

// parseOpenPromptUri reads vscode://nullify.nullify-vscode/open?prompt=...
// It returns the prompt as one line with unsafe characters removed (an empty prompt
// opens the chat with no prompt), or undefined for any other path, a
// repeated or too long prompt, or an unknown parameter.
export function parseOpenPromptUri(
  uriPath: string,
  query: string,
): { prompt: string } | undefined {
  if (uriPath !== OPEN_PATH) {
    return undefined;
  }
  const params = new URLSearchParams(query);
  for (const key of params.keys()) {
    if (key !== 'prompt') {
      return undefined;
    }
  }
  const all = params.getAll('prompt');
  if (all.length > 1) {
    return undefined;
  }
  const raw = all[0] ?? '';
  if (raw.length > MAX_PROMPT_CHARS) {
    return undefined;
  }
  return { prompt: safeText(raw).replace(/\s+/g, ' ').trim() };
}
