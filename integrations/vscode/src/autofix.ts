import { lstat, realpath } from 'fs/promises';
import * as path from 'path';
import { z } from 'zod';

import { resolveFilePath } from './deeplink';

import { normalizeRepoPath } from './findings';
import { safeLine, safeText, truncate } from './text';

// Autofix diffs come from `nullify findings fix-diff` (a finished run) or
// `nullify fix` (a new run). The diff is structured: files, hunks and lines
// with a mode (0 added, 1 removed, 2 unchanged). The extension applies it to
// the local file only after it checks every context and removed line.

export const MAX_FIX_FILES = 20;
const MAX_FIX_PATH_CHARS = 1024;
const MAX_FIX_LINES = 20_000;

const LINE_ADDED = 0;
const LINE_REMOVED = 1;
const LINE_UNCHANGED = 2;

const LineSchema = z.object({
  mode: z.number().int(),
  content: z.string(),
});

const HunkSchema = z.object({
  header: z.string(),
  wholeRange: z.object({
    lines: z.array(LineSchema).nullable(),
  }),
});

const FileSchema = z.object({
  origName: z.string(),
  newName: z.string(),
  hunks: z.array(HunkSchema).nullable(),
});

const DiffSchema = z.object({
  diffs: z.array(z.unknown()).nullable(),
  explanation: z.string().optional().catch(undefined),
  pullRequestTitle: z.string().optional().catch(undefined),
});

export interface FileChange {
  // path is repo-relative. For a deleted file it is the old path.
  readonly path: string;
  readonly isNew: boolean;
  readonly isDeleted: boolean;
  readonly hunks: readonly z.infer<typeof HunkSchema>[];
}

export interface FixProposal {
  readonly title: string;
  readonly explanation: string;
  readonly files: readonly FileChange[];
}

// parseFixDiff reads the diff object. It returns undefined when there is no
// usable diff, and throws when the shape is wrong.
export function parseFixDiff(data: unknown): FixProposal | undefined {
  const d = DiffSchema.parse(data);
  const files: FileChange[] = [];
  for (const raw of (d.diffs ?? []).slice(0, MAX_FIX_FILES)) {
    const f = FileSchema.parse(raw);
    const isNew = f.origName === '/dev/null' || f.origName === '';
    const isDeleted = f.newName === '/dev/null' || f.newName === '';
    const p = normalizeRepoPath(
      stripPrefix(isDeleted ? f.origName : f.newName),
    );
    if (p === '') {
      throw new Error('the fix names a file outside the repository');
    }
    files.push({ path: p, isNew, isDeleted, hunks: f.hunks ?? [] });
  }
  if (files.length === 0) {
    return undefined;
  }
  return {
    title: truncate(safeLine(d.pullRequestTitle ?? ''), 200),
    explanation: truncate(safeText(d.explanation ?? '').trim(), 4000),
    files,
  };
}

// fixFromRun reads the output of `nullify fix -o json`, whose "diff" field
// holds the same object as fix-diff.
export function fixFromRun(data: unknown): FixProposal | undefined {
  const run = z.object({ diff: z.unknown().optional() }).parse(data);
  return run.diff === undefined || run.diff === null
    ? undefined
    : parseFixDiff(run.diff);
}

function stripPrefix(name: string): string {
  return name.replace(/^[ab]\//, '');
}

export type ApplyResult =
  | { readonly ok: true; readonly content: string }
  | { readonly ok: false; readonly reason: string };

// applyFileChange applies the hunks to original. It refuses when a context or
// removed line differs from the local file, when hunks overlap, or when the
// change is too large.
export function applyFileChange(
  original: string,
  change: FileChange,
): ApplyResult {
  const eol = original.includes('\r\n') ? '\r\n' : '\n';
  const endsWithEol = original === '' || original.endsWith('\n');
  const body = original.endsWith(eol)
    ? original.slice(0, -eol.length)
    : original;
  const orig = original === '' ? [] : body.split(eol);

  const out: string[] = [];
  let cursor = 0;
  let total = 0;
  for (const hunk of change.hunks) {
    const m = hunk.header.match(/^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@/);
    if (!m) {
      return { ok: false, reason: 'the fix has a hunk Nullify cannot read' };
    }
    let idx = Math.max(0, Number(m[1]) - (m[2] === '0' ? 0 : 1));
    if (idx < cursor || idx > orig.length) {
      return {
        ok: false,
        reason: 'the fix does not match your local copy of the file',
      };
    }
    out.push(...orig.slice(cursor, idx));
    for (const line of hunk.wholeRange.lines ?? []) {
      total += 1;
      if (total > MAX_FIX_LINES) {
        return { ok: false, reason: 'the fix is too large to show' };
      }
      const content = line.content.replace(/\r$/, '');
      if (line.mode === LINE_ADDED) {
        out.push(content);
        continue;
      }
      if (line.mode !== LINE_REMOVED && line.mode !== LINE_UNCHANGED) {
        return { ok: false, reason: 'the fix has a line Nullify cannot read' };
      }
      if (orig[idx] !== content) {
        return {
          ok: false,
          reason:
            'the fix does not match your local copy of the file. Pull the latest changes, or open the fix in Nullify',
        };
      }
      if (line.mode === LINE_UNCHANGED) {
        out.push(content);
      }
      idx += 1;
    }
    cursor = idx;
  }
  out.push(...orig.slice(cursor));
  const joined = out.join(eol);
  return {
    ok: true,
    content: joined === '' || !endsWithEol ? joined : `${joined}${eol}`,
  };
}

// isGitSegment matches a path segment that names the .git folder, including
// the Windows forms with trailing dots or spaces and the short name GIT~1.
function isGitSegment(segment: string): boolean {
  let end = segment.length;
  while (end > 0 && (segment[end - 1] === '.' || segment[end - 1] === ' ')) {
    end -= 1;
  }
  const s = segment.slice(0, end).toLowerCase();
  return s === '.git' || /^git~\d+$/.test(s);
}

export type FixTarget =
  { ok: true; abs: string; exists: boolean } | { ok: false; reason: string };

// resolveFixTarget finds the file a fix may write. The path must stay inside
// the repository after links are followed, must not be under .git, and a
// file the fix creates must not exist yet (so the user is never shown a diff
// against an empty file that is in fact a different file).
export async function resolveFixTarget(
  root: string,
  relPath: string,
  isNew: boolean,
): Promise<FixTarget> {
  if (relPath.length > MAX_FIX_PATH_CHARS) {
    return { ok: false, reason: 'the path is too long' };
  }
  if (relPath.includes(':')) {
    return { ok: false, reason: 'the path names a file stream or drive' };
  }
  const abs = resolveFilePath(root, relPath);
  if (!abs) {
    return { ok: false, reason: 'the path is outside the repository' };
  }
  if (relPath.split(/[\\/]/).some(isGitSegment)) {
    return { ok: false, reason: 'the fix changes git internals' };
  }

  let realRoot: string;
  try {
    realRoot = await realpath(root);
  } catch {
    return { ok: false, reason: 'the repository folder is not readable' };
  }
  let existing = abs;
  for (;;) {
    try {
      await lstat(existing);
      break;
    } catch {
      const parent = path.dirname(existing);
      if (parent === existing) {
        return { ok: false, reason: 'the path is outside the repository' };
      }
      existing = parent;
    }
  }
  let realExisting: string;
  try {
    realExisting = await realpath(existing);
  } catch {
    return { ok: false, reason: 'the path is a broken link' };
  }
  const rel = path.relative(realRoot, realExisting);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return {
      ok: false,
      reason: 'the path leaves the repository through a link',
    };
  }

  const exists = existing === abs;
  if (isNew && exists) {
    return { ok: false, reason: 'the fix creates a file that already exists' };
  }
  return { ok: true, abs, exists };
}
