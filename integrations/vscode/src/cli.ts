import { spawn, type ChildProcess, type SpawnOptions } from 'child_process';
import { accessSync, constants, statSync } from 'fs';
import * as path from 'path';

import { safeText, truncate } from './text';

// Cli runs the public nullify CLI as a child process, without a shell, and
// reads its JSON output. Every value that comes from a user, a server or a
// URI goes in as one argv element, bound to its flag (--flag=value) or after
// "--", so it can never become another flag or a shell command.

export const DEFAULT_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;
const MAX_DETAIL_CHARS = 600;

// Exit codes of the public CLI (cmd/cli/cmd/exitcodes.go).
const EXIT_AUTH = 2;
const EXIT_NETWORK = 3;
const EXIT_USAGE = 4;

export type CliErrorKind =
  | 'missing'
  | 'not-found'
  | 'auth'
  | 'access'
  | 'network'
  | 'usage'
  | 'failed'
  | 'cancelled'
  | 'timeout'
  | 'too-large'
  | 'bad-output';

// CliError is a failed CLI run. detail is the cleaned end of stderr. stdout is
// what the CLI printed before a non-zero exit.
export class CliError extends Error {
  constructor(
    readonly kind: CliErrorKind,
    readonly detail: string,
    readonly exitCode?: number,
    readonly stdout: string = '',
  ) {
    super(`${kind}: ${detail}`);
    this.name = 'CliError';
  }
}

export type SpawnFn = (
  command: string,
  args: readonly string[],
  options: SpawnOptions,
) => ChildProcess;

export interface RunOptions {
  readonly cwd?: string;
  readonly stdin?: string;
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  // okExits are exit codes that still mean the output is valid, such as 1
  // for `nullify review` when a finding blocks.
  readonly okExits?: readonly number[];
}

export interface RunOutput {
  readonly stdout: string;
  readonly stderr: string;
}

// ACCESS_PATTERN matches the CLI's text for a refused permission (HTTP 403 or
// an RBAC message), which the CLI reports with the network exit code.
const ACCESS_PATTERN =
  /\bAPI error 403\b|\b403\b|forbidden|permission|not authori[sz]ed to|access denied|requires? (?:the |an? )?[\w-]* ?role\b/i;

// classifyExit maps an exit code and stderr to an error kind.
export function classifyExit(code: number, stderr: string): CliErrorKind {
  switch (code) {
    case EXIT_AUTH:
      return 'auth';
    case EXIT_NETWORK:
      if (ACCESS_PATTERN.test(stderr)) {
        return 'access';
      }
      return /\bAPI error 404\b/.test(stderr) ? 'not-found' : 'network';
    case EXIT_USAGE:
      return 'usage';
    default:
      return ACCESS_PATTERN.test(stderr) ? 'access' : 'failed';
  }
}

// errorDetail returns the last lines of stderr, cleaned for display.
export function errorDetail(stderr: string): string {
  const lines = safeText(stderr)
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '');
  const tail = lines.slice(-4).join(' ');
  const text =
    tail.length > MAX_DETAIL_CHARS ? `…${tail.slice(-MAX_DETAIL_CHARS)}` : tail;
  return text.replace(/^Error:\s*/, '');
}

// describeError is the one-line message a user sees for a failed run.
export function describeError(err: unknown): string {
  if (!(err instanceof CliError)) {
    return truncate(safeText(String(err)), MAX_DETAIL_CHARS);
  }
  const detail = err.detail ? ` ${err.detail}` : '';
  switch (err.kind) {
    case 'missing':
      return 'The nullify CLI was not found. Install it from https://github.com/Nullify-Platform/cli, or set nullify.binaryPath.';
    case 'auth':
      return `You are not signed in to Nullify. Run "Nullify: Sign In".${detail}`;
    case 'access':
      return `Your Nullify role does not allow this. Ask a Nullify admin for a role that does.${detail}`;
    case 'not-found':
      return `Nullify could not find it. It may have been resolved or removed.${detail}`;
    case 'network':
      return `Nullify could not be reached or refused the request.${detail}`;
    case 'usage':
      return `This version of the nullify CLI does not support this request. Run "nullify update".${detail}`;
    case 'cancelled':
      return 'Cancelled.';
    case 'timeout':
      return 'The nullify CLI did not finish in time.';
    case 'too-large':
      return 'The nullify CLI returned more output than Nullify reads.';
    case 'bad-output':
      return `The nullify CLI returned output that Nullify cannot read.${detail}`;
    case 'failed':
      return `The nullify CLI failed.${detail}`;
  }
}

// flag binds a value to its flag as one argv element.
export function flag(name: string, value: string): string {
  return `--${name}=${value}`;
}

// ID_PATTERN is the shape of a finding, threat or scan id. It never starts
// with "-", so an id can never read as a flag.
const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export function isSafeId(id: string): boolean {
  return ID_PATTERN.test(id);
}

// resolveExecutable returns the absolute path of the CLI. An absolute
// setting is used as it is. A bare name is looked up only in the absolute
// entries of PATH, never in the current folder: a workspace cannot put its
// own "nullify" in front of the real one (Windows and VS Code terminals
// otherwise search the working folder). On Windows only .exe and .com files
// match, because a .cmd or .bat file needs a shell. Any other relative path
// is refused.
export function resolveExecutable(
  setting: string,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string | undefined {
  const p = platform === 'win32' ? path.win32 : path.posix;
  const name = setting.trim() === '' ? 'nullify' : setting.trim();
  if (p.isAbsolute(name)) {
    return isExecutable(name, platform) ? name : undefined;
  }
  if (name.includes('/') || name.includes('\\')) {
    return undefined;
  }
  const names =
    platform === 'win32'
      ? /\.(?:exe|com)$/i.test(name)
        ? [name]
        : [`${name}.exe`, `${name}.com`]
      : [name];
  const pathVar =
    platform === 'win32' ? (env.Path ?? env.PATH ?? '') : (env.PATH ?? '');
  for (const dir of pathVar.split(p.delimiter)) {
    if (!p.isAbsolute(dir)) {
      continue;
    }
    for (const n of names) {
      const candidate = p.join(dir, n);
      if (isExecutable(candidate, platform)) {
        return candidate;
      }
    }
  }
  return undefined;
}

function isExecutable(file: string, platform: NodeJS.Platform): boolean {
  try {
    if (!statSync(file).isFile()) {
      return false;
    }
    if (platform !== 'win32') {
      accessSync(file, constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

export class Cli {
  constructor(
    private readonly binary: () => string | undefined,
    private readonly spawnFn: SpawnFn = spawn,
  ) {}

  // run starts the CLI with args and returns stdout. It rejects with a
  // CliError on a non-zero exit, a timeout, a cancel or too much output.
  async run(args: readonly string[], opts: RunOptions = {}): Promise<string> {
    return (await this.runBoth(args, opts)).stdout;
  }

  // runBoth is run for a command that reports on stderr.
  runBoth(args: readonly string[], opts: RunOptions = {}): Promise<RunOutput> {
    const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

    return new Promise<RunOutput>((resolve, reject) => {
      if (opts.signal?.aborted) {
        reject(new CliError('cancelled', ''));
        return;
      }

      const binary = this.binary();
      if (binary === undefined) {
        reject(new CliError('missing', ''));
        return;
      }

      let child: ChildProcess;
      try {
        child = this.spawnFn(binary, args, {
          cwd: opts.cwd,
          shell: false,
          windowsHide: true,
          stdio: ['pipe', 'pipe', 'pipe'],
          env: { ...process.env, NO_COLOR: '1' },
        });
      } catch (err) {
        reject(new CliError('missing', String(err)));
        return;
      }

      const stdout: Buffer[] = [];
      let stdoutBytes = 0;
      let stderr = '';
      let failure: CliError | undefined;
      let settled = false;

      const stop = (err: CliError): void => {
        if (!failure) {
          failure = err;
        }
        child.kill();
      };
      const onAbort = (): void => stop(new CliError('cancelled', ''));
      opts.signal?.addEventListener('abort', onAbort, { once: true });
      const timer = setTimeout(
        () => stop(new CliError('timeout', '')),
        timeoutMs,
      );

      const finish = (fn: () => void): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        opts.signal?.removeEventListener('abort', onAbort);
        fn();
      };

      child.stdout?.on('data', (d: Buffer) => {
        stdoutBytes += d.length;
        if (stdoutBytes > maxBytes) {
          stop(new CliError('too-large', ''));
          return;
        }
        stdout.push(d);
      });
      child.stderr?.on('data', (d: Buffer) => {
        if (stderr.length < MAX_STDERR_BYTES) {
          stderr += d.toString('utf8');
        }
      });
      child.on('error', (err: NodeJS.ErrnoException) => {
        const kind: CliErrorKind = err.code === 'ENOENT' ? 'missing' : 'failed';
        finish(() => reject(failure ?? new CliError(kind, err.message)));
      });
      child.on('close', (code) => {
        finish(() => {
          if (failure) {
            reject(failure);
            return;
          }
          if (code !== 0 && !(code !== null && opts.okExits?.includes(code))) {
            const exit = code ?? -1;
            reject(
              new CliError(
                classifyExit(exit, stderr),
                errorDetail(stderr),
                exit,
                Buffer.concat(stdout).toString('utf8'),
              ),
            );
            return;
          }
          resolve({ stdout: Buffer.concat(stdout).toString('utf8'), stderr });
        });
      });

      child.stdin?.on('error', () => undefined);
      child.stdin?.end(opts.stdin ?? '');
    });
  }

  // json runs the CLI and parses stdout as JSON.
  async json(args: readonly string[], opts: RunOptions = {}): Promise<unknown> {
    const out = await this.run(args, opts);
    return parseJson(out);
  }
}

// parseJson parses CLI output. Empty output and "null" read as null.
export function parseJson(out: string): unknown {
  const trimmed = out.trim();
  if (trimmed === '' || trimmed === 'null') {
    return null;
  }
  try {
    return JSON.parse(trimmed) as unknown;
  } catch (err) {
    throw new CliError('bad-output', truncate(String(err), 200));
  }
}
