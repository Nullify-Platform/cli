import * as assert from 'assert';
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, test } from 'node:test';

import {
  Cli,
  CliError,
  classifyExit,
  describeError,
  errorDetail,
  flag,
  isSafeId,
  resolveExecutable,
  type CliErrorKind,
} from './cli';

// The CLI stand-in is a real node process, so these tests cover spawning,
// stdin, exit codes, output limits and cancellation for real.
const node = new Cli(() => process.execPath);

function script(body: string): string[] {
  return ['-e', body];
}

describe('Cli.run', () => {
  const cases: {
    name: string;
    args: string[];
    stdin?: string;
    okExits?: number[];
    maxBytes?: number;
    timeoutMs?: number;
    abortAfterMs?: number;
    want?: string;
    wantKind?: CliErrorKind;
  }[] = [
    {
      name: 'stdout of a zero exit',
      args: script('process.stdout.write("[1]")'),
      want: '[1]',
    },
    {
      name: 'stdin reaches the process unchanged',
      args: script(
        'let d="";process.stdin.on("data",c=>d+=c).on("end",()=>process.stdout.write(d))',
      ),
      stdin: 'line one\n"quoted" $HOME `x`',
      want: 'line one\n"quoted" $HOME `x`',
    },
    {
      name: 'an argument with shell characters is one argv element',
      args: [
        '-e',
        'process.stdout.write(JSON.stringify(process.argv.slice(1)))',
        '--',
        '$(touch /tmp/x); rm -rf ~ | cat',
      ],
      want: '["$(touch /tmp/x); rm -rf ~ | cat"]',
    },
    {
      name: 'exit 2 is a sign-in error',
      args: script(
        'process.stderr.write("Error: not signed in");process.exit(2)',
      ),
      wantKind: 'auth',
    },
    {
      name: 'exit 3 with a 403 is an access error',
      args: script(
        'process.stderr.write("Error: request failed: 403 Forbidden");process.exit(3)',
      ),
      wantKind: 'access',
    },
    {
      name: 'exit 3 without a 403 is a network error',
      args: script('process.stderr.write("dial tcp: timeout");process.exit(3)'),
      wantKind: 'network',
    },
    {
      name: 'exit 4 is a usage error',
      args: script('process.exit(4)'),
      wantKind: 'usage',
    },
    {
      name: 'exit 1 is a failure',
      args: script('process.exit(1)'),
      wantKind: 'failed',
    },
    {
      name: 'an allowed exit code keeps the output',
      args: script('process.stdout.write("{}");process.exit(1)'),
      okExits: [1],
      want: '{}',
    },
    {
      name: 'too much output stops the process',
      args: script('process.stdout.write("x".repeat(5000))'),
      maxBytes: 100,
      wantKind: 'too-large',
    },
    {
      name: 'a slow process times out',
      args: script('setTimeout(()=>{},10000)'),
      timeoutMs: 200,
      wantKind: 'timeout',
    },
    {
      name: 'abort cancels the process',
      args: script('setTimeout(()=>{},10000)'),
      abortAfterMs: 100,
      wantKind: 'cancelled',
    },
  ];
  for (const tc of cases) {
    test(tc.name, async () => {
      const abort = new AbortController();
      setTimeout(() => abort.abort(), tc.abortAfterMs ?? 60_000).unref();
      const run = node.run(tc.args, {
        stdin: tc.stdin,
        okExits: tc.okExits,
        maxBytes: tc.maxBytes,
        timeoutMs: tc.timeoutMs,
        signal: abort.signal,
      });
      const got = await run.then(
        (out) => ({ out, kind: undefined as CliErrorKind | undefined }),
        (err: CliError) => ({ out: undefined, kind: err.kind }),
      );
      assert.deepStrictEqual(got, { out: tc.want, kind: tc.wantKind });
    });
  }

  const missingCases: { name: string; binary: string | undefined }[] = [
    {
      name: 'a binary that does not exist',
      binary: '/nonexistent/nullify-binary',
    },
    { name: 'a binary that did not resolve', binary: undefined },
  ];
  for (const tc of missingCases) {
    test(`${tc.name} is reported as missing`, async () => {
      await assert.rejects(
        new Cli(() => tc.binary).run(['whoami']),
        (err: CliError) => err.kind === 'missing',
      );
    });
  }
});

describe('resolveExecutable', { skip: process.platform === 'win32' }, () => {
  const root = mkdtempSync(path.join(os.tmpdir(), 'nullify-bin-test-'));
  const bin = path.join(root, 'bin');
  const workspace = path.join(root, 'ws');
  mkdirSync(bin);
  mkdirSync(workspace);
  for (const dir of [bin, workspace]) {
    writeFileSync(path.join(dir, 'nullify'), '#!/bin/sh\n');
    chmodSync(path.join(dir, 'nullify'), 0o755);
  }
  writeFileSync(path.join(bin, 'notexec'), '');
  const cases: {
    name: string;
    setting: string;
    pathVar: string;
    want: string | undefined;
  }[] = [
    {
      name: 'the default name is found on PATH',
      setting: '',
      pathVar: `/nonexistent:${bin}`,
      want: path.join(bin, 'nullify'),
    },
    {
      name: 'a relative PATH entry is never searched',
      setting: '',
      pathVar: `.:ws:${path.relative(process.cwd(), workspace)}`,
      want: undefined,
    },
    {
      name: 'an empty PATH entry (the current folder) is never searched',
      setting: '',
      pathVar: ':',
      want: undefined,
    },
    {
      name: 'an absolute setting is used as it is',
      setting: path.join(workspace, 'nullify'),
      pathVar: '',
      want: path.join(workspace, 'nullify'),
    },
    {
      name: 'a relative path setting is refused',
      setting: './ws/nullify',
      pathVar: root,
      want: undefined,
    },
    {
      name: 'a file that is not executable is skipped',
      setting: 'notexec',
      pathVar: bin,
      want: undefined,
    },
    {
      name: 'a folder is not a binary',
      setting: bin,
      pathVar: '',
      want: undefined,
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.strictEqual(
        resolveExecutable(tc.setting, { PATH: tc.pathVar }, 'linux'),
        tc.want,
      ),
    );
  }
});

describe('classifyExit', () => {
  const cases: [number, string, CliErrorKind][] = [
    [2, '', 'auth'],
    [
      3,
      'API error 403 on /sast/findings/x/allowlist: missing permission',
      'access',
    ],
    [3, 'you do not have permission to allowlist', 'access'],
    [3, 'requires the admin role', 'access'],
    [3, 'connection refused', 'network'],
    [
      3,
      'API error 404 on /sast/findings/x/triage: not found: finding not found',
      'not-found',
    ],
    [4, '', 'usage'],
    [1, 'forbidden', 'access'],
    [1, 'unknown finding type', 'failed'],
  ];
  for (const [code, stderr, want] of cases) {
    test(`${code} ${JSON.stringify(stderr)}`, () =>
      assert.strictEqual(classifyExit(code, stderr), want));
  }
});

describe('errorDetail and describeError', () => {
  test('control characters and the Error prefix are removed', () => {
    assert.strictEqual(
      errorDetail('Error: bad \u001b]52;c;eA==\u0007thing\n'),
      'bad ]52;c;eA==thing',
    );
  });
  test('an access error says the role does not allow it and keeps the detail', () => {
    const msg = describeError(new CliError('access', '403 Forbidden'));
    assert.match(msg, /role does not allow this/);
    assert.match(msg, /403 Forbidden/);
  });
});

describe('flag and isSafeId', () => {
  test('flag binds the value to its name', () =>
    assert.strictEqual(flag('reason', '--host=evil'), '--reason=--host=evil'));
  const ids: [string, boolean][] = [
    ['01JF2X8Y9Z', true],
    ['abc-123_x.y:z', true],
    ['-rf', false],
    ['--host=x', false],
    ['', false],
    ['a b', false],
    ['a/b', false],
    ['x'.repeat(129), false],
  ];
  for (const [id, want] of ids) {
    test(`isSafeId(${JSON.stringify(id.slice(0, 20))})`, () =>
      assert.strictEqual(isSafeId(id), want));
  }
});
