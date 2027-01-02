import { execFile } from 'child_process';
import { existsSync } from 'fs';
import * as path from 'path';

import { CliError, describeError, type Cli } from './cli';
import { changedDependencies, manifestKind, parseManifest } from './manifests';
import { checkDependencies } from './packagecheck';
import type { PackageVerdict } from './packages';
import type { Level } from './presentation';
import { safeLine, truncate } from './text';

// The check of the staged change: secrets, with the same local scan that the
// CLI runs before a commit, and package policy in staged manifests. It reads
// the staged copy of each file, not the working copy, because that is what
// the commit will hold. It has no vscode import, so node --test covers it.

const GIT_TIMEOUT_MS = 10_000;
const SCAN_TIMEOUT_MS = 60_000;
const MAX_GIT_BYTES = 8 * 1024 * 1024;
const MAX_MANIFESTS = 20;
const MAX_PROBLEMS = 200;

export type Git = (
  root: string,
  args: readonly string[],
  signal: AbortSignal,
) => Promise<string>;

export const runGit: Git = (root, args, signal) =>
  new Promise((resolve, reject) => {
    execFile(
      'git',
      ['-C', root, '-c', 'core.fsmonitor=false', '--no-pager', ...args],
      {
        timeout: GIT_TIMEOUT_MS,
        maxBuffer: MAX_GIT_BYTES,
        windowsHide: true,
        signal,
        env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', LC_ALL: 'C' },
      },
      (err, stdout) => (err ? reject(err) : resolve(stdout)),
    );
  });

// scmRoot is the repository that a Source Control menu acts on. The menu gives
// a provider with its root, or a group with only its files. It returns "" when
// the repository of a group cannot be found, and undefined when the command
// did not come from Source Control.
export async function scmRoot(
  git: Git,
  from: unknown,
): Promise<string | undefined> {
  const { rootUri, resourceStates } = (from ?? {}) as {
    rootUri?: { fsPath?: unknown };
    resourceStates?: readonly { resourceUri?: { fsPath?: unknown } }[];
  };
  if (typeof rootUri?.fsPath === 'string') {
    return rootUri.fsPath;
  }
  if (!Array.isArray(resourceStates)) {
    return undefined;
  }
  const file: unknown = resourceStates[0]?.resourceUri?.fsPath;
  if (typeof file !== 'string') {
    return '';
  }
  let dir = path.dirname(file);
  while (!existsSync(dir) && path.dirname(dir) !== dir) {
    dir = path.dirname(dir);
  }
  try {
    const up = await git(
      dir,
      ['rev-parse', '--show-cdup'],
      AbortSignal.timeout(GIT_TIMEOUT_MS),
    );
    return path.resolve(dir, up.trim());
  } catch {
    return '';
  }
}

export interface StagedFile {
  readonly path: string;
  readonly blob: string;
  // baseBlob is the committed copy, or "" for a new file.
  readonly baseBlob: string;
}

const REGULAR_FILE = /^100/;

// parseRaw reads `git diff --cached --raw -z`. Links and submodules have no
// content to check.
export function parseRaw(raw: string): StagedFile[] {
  const parts = raw.split('\0');
  const out: StagedFile[] = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const m = /^:(\d+) (\d+) ([0-9a-f]+) ([0-9a-f]+) [A-Z]/.exec(
      parts[i] ?? '',
    );
    if (m && REGULAR_FILE.test(m[2] ?? '')) {
      out.push({
        path: parts[i + 1] ?? '',
        blob: m[4] ?? '',
        baseBlob: /^0+$/.test(m[3] ?? '') ? '' : (m[3] ?? ''),
      });
    }
  }
  return out;
}

export interface StagedSecret {
  readonly path: string;
  readonly line: number;
  readonly what: string;
}

export interface StagedScan {
  // finished is false when the output has no result line, so nothing in it
  // can read as clean.
  readonly finished: boolean;
  readonly secrets: readonly StagedSecret[];
  readonly skipped: readonly string[];
}

// parseStagedScan reads the text of `nullify secrets scan-staged`.
export function parseStagedScan(text: string): StagedScan {
  const secrets: StagedSecret[] = [];
  const skipped: string[] = [];
  let finished = false;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('Not scanned: ')) {
      // The scan reads text only, so a picture or another binary file is not
      // a gap in it.
      if (line.endsWith(' (binary file)')) {
        continue;
      }
      skipped.push(truncate(safeLine(line.slice(13)), 300));
      continue;
    }
    if (/^(?:No secrets|\d+ secrets?) found in staged changes\b/.test(line)) {
      finished = true;
      continue;
    }
    const m = /^(.+?):(\d+): (.+)$/.exec(line);
    if (m && !finished) {
      secrets.push({
        path: m[1] ?? '',
        line: Math.max(1, Number(m[2])),
        what: truncate(safeLine(m[3] ?? ''), 200),
      });
    }
  }
  return { finished, secrets, skipped };
}

export interface Hunk {
  readonly oldStart: number;
  readonly oldCount: number;
  readonly newStart: number;
  readonly newCount: number;
}

export function parseHunks(diff: string): Hunk[] {
  return [
    ...diff.matchAll(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/gm),
  ].map((m) => ({
    oldStart: Number(m[1]),
    oldCount: Number(m[2] ?? 1),
    newStart: Number(m[3]),
    newCount: Number(m[4] ?? 1),
  }));
}

// workingLine maps a line of the staged copy to the working copy. edited
// means that the line changed after it was staged.
export function workingLine(
  hunks: readonly Hunk[],
  line: number,
): { line: number; edited: boolean } {
  let shift = 0;
  for (const h of hunks) {
    if (h.oldCount === 0) {
      if (line <= h.oldStart) {
        break;
      }
    } else if (line < h.oldStart) {
      break;
    } else if (line < h.oldStart + h.oldCount) {
      const into = Math.min(line - h.oldStart, Math.max(0, h.newCount - 1));
      return { line: Math.max(1, h.newStart + into), edited: true };
    }
    shift += h.newCount - h.oldCount;
  }
  return { line: line + shift, edited: false };
}

export interface StagedProblem {
  readonly path: string;
  // line is 1-based, in the working copy.
  readonly line: number;
  readonly level: Level;
  readonly message: string;
  readonly verdict?: PackageVerdict;
}

export interface StagedResult {
  readonly problems: readonly StagedProblem[];
  readonly notChecked: readonly string[];
  // signedOut means that staged packages were left out because the user is
  // signed out. It is not a failure.
  readonly signedOut?: boolean;
}

export const NOTHING_STAGED: StagedResult = { problems: [], notChecked: [] };

// stagedState identifies the staged change by the content of its files. The
// caller checks again only when it differs.
export function stagedState(
  git: Git,
  root: string,
  signal: AbortSignal,
): Promise<string> {
  return git(
    root,
    [
      'diff',
      '--cached',
      '--raw',
      '-z',
      '--no-abbrev',
      '--no-renames',
      '--no-ext-diff',
      '--diff-filter=ACMT',
    ],
    signal,
  );
}

// PackageCheck says whether to check staged packages. The policy check needs a
// sign-in.
export type PackageCheck = 'on' | 'off' | 'signed-out';

export interface StagedOptions {
  readonly cli: Pick<Cli, 'json' | 'runBoth'>;
  readonly git: Git;
  readonly root: string;
  readonly packages: PackageCheck;
  readonly signal: AbortSignal;
}

export async function checkStaged(
  state: string,
  opts: StagedOptions,
): Promise<StagedResult> {
  const files = parseRaw(state);
  if (files.length === 0) {
    return NOTHING_STAGED;
  }

  const [secrets, packages] = await Promise.all([
    stagedSecrets(opts),
    opts.packages === 'off' ? NOTHING_STAGED : stagedPackages(files, opts),
  ]);
  if (opts.signal.aborted) {
    throw new CliError('cancelled', '');
  }

  const found = [...secrets.problems, ...packages.problems].slice(
    0,
    MAX_PROBLEMS,
  );
  return {
    problems: await inWorkingCopy(found, opts),
    notChecked: [...secrets.notChecked, ...packages.notChecked],
    signedOut: packages.signedOut ?? false,
  };
}

async function stagedSecrets(opts: StagedOptions): Promise<StagedResult> {
  let scan: StagedScan;
  try {
    const out = await opts.cli.runBoth(['secrets', 'scan-staged'], {
      cwd: opts.root,
      signal: opts.signal,
      timeoutMs: SCAN_TIMEOUT_MS,
      okExits: [1],
    });
    scan = parseStagedScan(out.stderr);
  } catch (err) {
    return {
      problems: [],
      notChecked: [
        `Staged files were not scanned for secrets: ${describeError(err)}`,
      ],
    };
  }
  return {
    problems: scan.secrets.map((s) => ({
      path: s.path,
      line: s.line,
      level: 0,
      message: `A secret is staged for commit: ${s.what}. Remove it, or move it to an environment variable or a secret store.`,
    })),
    notChecked: [
      ...(scan.finished
        ? []
        : [
            'The scan of the staged files for secrets did not finish. Run "nullify update" if this continues.',
          ]),
      ...scan.skipped.map((s) => `Not scanned for secrets: ${s}`),
    ],
  };
}

async function stagedPackages(
  files: readonly StagedFile[],
  opts: StagedOptions,
): Promise<StagedResult> {
  const manifests = files.flatMap((f) => {
    const kind = manifestKind(f.path);
    return kind ? [{ ...f, kind }] : [];
  });
  const problems: StagedProblem[] = [];
  const notChecked = manifests
    .slice(MAX_MANIFESTS)
    .map((f) => `Packages were not checked in ${safeLine(f.path)}.`);

  for (const f of manifests.slice(0, MAX_MANIFESTS)) {
    try {
      const read = (blob: string): Promise<string> =>
        opts.git(opts.root, ['cat-file', 'blob', blob], opts.signal);
      const changed = changedDependencies(
        parseManifest(f.kind, await read(f.blob)),
        f.baseBlob ? parseManifest(f.kind, await read(f.baseBlob)) : undefined,
      );
      if (changed.length === 0) {
        continue;
      }
      if (opts.packages === 'signed-out') {
        return { problems: [], notChecked: [], signedOut: true };
      }
      const check = await checkDependencies(
        opts.cli,
        changed,
        opts.root,
        opts.signal,
      );
      notChecked.push(
        ...check.problems.map((p) => `${safeLine(f.path)}: ${p}`),
      );
      for (const v of check.results) {
        if (v.kind === 'policy-denied' || v.kind === 'malicious') {
          problems.push({
            path: f.path,
            line: v.dependency.line,
            level: 0,
            message: `Staged for commit: ${v.message}`,
            verdict: v,
          });
        }
      }
    } catch (err) {
      notChecked.push(
        `Packages were not checked in ${safeLine(f.path)}: ${describeError(err)}`,
      );
    }
  }
  return { problems, notChecked };
}

// inWorkingCopy moves each problem to its line in the file on disk, and says
// so when the line changed after it was staged.
async function inWorkingCopy(
  problems: readonly StagedProblem[],
  opts: StagedOptions,
): Promise<StagedProblem[]> {
  const hunks = new Map<string, Hunk[]>();
  for (const p of new Set(problems.map((x) => x.path))) {
    const diff = await opts
      .git(
        opts.root,
        [
          'diff',
          '-U0',
          '--no-color',
          '--no-ext-diff',
          '--no-textconv',
          '--',
          `:(literal)${p}`,
        ],
        opts.signal,
      )
      .catch(() => '');
    hunks.set(p, parseHunks(diff));
  }
  return problems.map((p) => {
    const at = workingLine(hunks.get(p.path) ?? [], p.line);
    return {
      ...p,
      line: at.line,
      message: at.edited
        ? `${p.message} You changed this line after you staged it: stage the file again.`
        : p.message,
    };
  });
}

export interface StagedStatus {
  readonly text: string;
  readonly tooltip: string;
  readonly alert: boolean;
}

const SIGNED_OUT_NOTE =
  'You are signed out, so the staged packages were not checked against your package policy. Run "Nullify: Sign In" to check them.';

// stagedStatus is the status bar text. A clean staged change shows nothing.
export function stagedStatus(r: StagedResult): StagedStatus | undefined {
  const n = r.problems.length;
  const gaps = r.notChecked.slice(0, 5);
  const notes = [...gaps, ...(r.signedOut ? [SIGNED_OUT_NOTE] : [])].join('\n');
  if (n > 0) {
    return {
      text: `$(shield) ${n} staged ${n === 1 ? 'problem' : 'problems'}${gaps.length > 0 ? ', not fully checked' : ''}`,
      tooltip: [
        `Nullify found ${n} ${n === 1 ? 'problem' : 'problems'} in the change you are about to commit.`,
        notes,
      ]
        .filter((s) => s !== '')
        .join('\n'),
      alert: true,
    };
  }
  return notes
    ? {
        text:
          gaps.length > 0
            ? '$(shield) Staged change not fully checked'
            : '$(shield) Staged packages: sign in to check',
        tooltip: notes,
        alert: false,
      }
    : undefined;
}

// The Git hooks that the CLI can add. Every CLI version checks the workspace
// Git policy when the user is signed in. What the pre-commit hook does without
// one differs between versions, so the text promises no more than that.
export const HOOK_OFFER =
  'Nullify found a problem in the change you are about to commit. A Git hook can check commits outside this editor too, against your workspace Git policy, while you are signed in.';

// The picker cuts a detail at about 85 characters, so each one is shorter.
export const HOOK_CHOICES = [
  {
    label: 'Before each commit',
    detail:
      'Checks the staged change against your workspace Git policy, while you are signed in.',
    flag: '--pre-commit',
    picked: true,
  },
  {
    label: 'Before each push',
    detail:
      'Uses credits when no Git policy is active: an AI review of each branch you push.',
    flag: '--pre-push',
    picked: false,
  },
] as const;

// commitHookMissing reads `nullify hooks status`. Unknown output does not
// lead to an offer.
export function commitHookMissing(status: string): boolean {
  return /^\s*pre-commit: not installed\b/m.test(status);
}
