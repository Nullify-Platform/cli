import { z } from 'zod';

import { CliError, parseJson, type Cli, type RunOptions } from './cli';
import { normalizeRepoPath } from './findings';
import type { Level } from './presentation';
import type { ReviewScope } from './reviewstate';
import { safeLine, safeText, truncate } from './text';

// `nullify review -o json` output, read into diagnostics. Exit code 1 means
// a finding blocks; the JSON on stdout is still the full result.

const REVIEW_OK_EXITS = [1] as const;
const EXIT_INCOMPLETE = 3;
const REVIEW_TIMEOUT_MS = 15 * 60_000;
const MAX_REVIEW_FINDINGS = 200;

// reviewArgs compares the staged change with HEAD, as Source Control does. The
// CLI compares with the base branch when no base is given.
export function reviewArgs(scope: ReviewScope): string[] {
  const staged = scope === 'staged' ? ['--staged', '--base', 'HEAD'] : [];
  return ['review', ...staged, '-o', 'json'];
}

const FindingSchema = z.object({
  file: z.string(),
  line: z.number().int().catch(1),
  endLine: z.number().int().catch(0),
  severity: z.string().catch(''),
  confidence: z.string().catch(''),
  title: z.string().catch('Security issue'),
  explanation: z.string().catch(''),
  exploit: z.string().catch(''),
});

const SecretSchema = z.object({
  file: z.string(),
  line: z.number().int().catch(1),
});

const ResultSchema = z.object({
  finished: z.boolean().catch(false),
  summary: z.string().catch(''),
  notChecked: z.string().catch(''),
  findings: z.array(z.unknown()).nullable().catch([]),
  localSecrets: z.array(z.unknown()).nullable().catch([]),
});

export interface ReviewIssue {
  readonly path: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly level: Level;
  readonly message: string;
}

export interface ReviewOutcome {
  readonly finished: boolean;
  readonly summary: string;
  readonly notChecked: string;
  readonly issues: readonly ReviewIssue[];
}

function levelOf(severity: string): Level {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return 0;
    case 'MEDIUM':
      return 1;
    default:
      return 2;
  }
}

function word(s: string): string {
  const w = safeLine(s).toLowerCase();
  return w === '' ? 'unknown' : w;
}

export function parseReview(data: unknown): ReviewOutcome {
  const r = ResultSchema.parse(data);
  const issues: ReviewIssue[] = [];

  for (const row of (r.findings ?? []).slice(0, MAX_REVIEW_FINDINGS)) {
    const f = FindingSchema.safeParse(row);
    const p = f.success ? normalizeRepoPath(f.data.file) : '';
    if (!f.success || p === '') {
      continue;
    }
    const start = Math.max(1, f.data.line);
    const detail = [f.data.explanation, f.data.exploit]
      .map((s) => safeText(s).trim())
      .filter((s) => s !== '')
      .join('\n\n');
    issues.push({
      path: p,
      startLine: start,
      endLine: Math.max(start, f.data.endLine),
      level: levelOf(f.data.severity),
      message: truncate(
        `${safeLine(f.data.title)} (${word(f.data.severity)} severity, ${word(f.data.confidence)} confidence)${detail ? `\n${detail}` : ''}`,
        4000,
      ),
    });
  }

  for (const row of (r.localSecrets ?? []).slice(0, MAX_REVIEW_FINDINGS)) {
    const s = SecretSchema.safeParse(row);
    const p = s.success ? normalizeRepoPath(s.data.file) : '';
    if (!s.success || p === '') {
      continue;
    }
    const line = Math.max(1, s.data.line);
    issues.push({
      path: p,
      startLine: line,
      endLine: line,
      level: 0,
      message:
        'A secret is on an added line. Remove it and rotate it before you push.',
    });
  }

  return {
    finished: r.finished,
    summary: truncate(safeText(r.summary).trim(), 4000),
    notChecked: truncate(safeText(r.notChecked).trim(), 2000),
    issues,
  };
}

// runReview runs the review. The CLI exits 3 both when it could not review at
// all and when the review stopped early. In the second case it prints the
// findings so far with finished set to false, and those are returned.
export async function runReview(
  cli: Pick<Cli, 'json'>,
  scope: ReviewScope,
  opts: Pick<RunOptions, 'cwd' | 'signal'>,
): Promise<ReviewOutcome> {
  try {
    return parseReview(
      await cli.json(reviewArgs(scope), {
        ...opts,
        timeoutMs: REVIEW_TIMEOUT_MS,
        okExits: REVIEW_OK_EXITS,
      }),
    );
  } catch (err) {
    const partial =
      err instanceof CliError && err.exitCode === EXIT_INCOMPLETE
        ? partialReview(err.stdout)
        : undefined;
    if (partial) {
      return partial;
    }
    throw err;
  }
}

function partialReview(stdout: string): ReviewOutcome | undefined {
  try {
    const data = parseJson(stdout);
    return z.object({ finished: z.literal(false) }).safeParse(data).success
      ? parseReview(data)
      : undefined;
  } catch {
    return undefined;
  }
}
