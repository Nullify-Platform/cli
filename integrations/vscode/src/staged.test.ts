import * as assert from 'assert';
import { execFileSync } from 'child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, test } from 'node:test';

import { CliError, type RunOutput } from './cli';
import {
  checkStaged,
  commitHookMissing,
  HOOK_CHOICES,
  HOOK_OFFER,
  parseHunks,
  parseRaw,
  parseStagedScan,
  runGit,
  scmRoot,
  stagedState,
  stagedStatus,
  workingLine,
  type PackageCheck,
  type StagedFile,
  type StagedResult,
  type StagedScan,
  type StagedStatus,
} from './staged';

const A = 'a'.repeat(40);
const B = 'b'.repeat(40);
const ZERO = '0'.repeat(40);

describe('parseRaw', () => {
  const cases: { name: string; raw: string; want: StagedFile[] }[] = [
    { name: 'nothing staged', raw: '', want: [] },
    {
      name: 'a changed and a new file, with a space in the name',
      raw: `:100644 100644 ${A} ${B} M\0src/a b.ts\0:000000 100755 ${ZERO} ${A} A\0run.sh\0`,
      want: [
        { path: 'src/a b.ts', blob: B, baseBlob: A },
        { path: 'run.sh', blob: A, baseBlob: '' },
      ],
    },
    {
      name: 'links and submodules are left out',
      raw: `:000000 120000 ${ZERO} ${A} A\0link\0:000000 160000 ${ZERO} ${B} A\0sub\0`,
      want: [],
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.deepStrictEqual(parseRaw(tc.raw), tc.want));
  }
});

describe('parseStagedScan', () => {
  const cases: { name: string; text: string; want: StagedScan }[] = [
    {
      name: 'secrets, a skipped file and the CLI error line',
      text: 'src/a.ts:12: AWS Access Key ID\nC:x:3: Private key\nNot scanned: big.sql (larger than 5242880 bytes)\nNot scanned: a.ts (cannot be read: git failed)\n2 secrets found in staged changes. Remove each secret.\nError: secrets are staged for commit\n',
      want: {
        finished: true,
        secrets: [
          { path: 'src/a.ts', line: 12, what: 'AWS Access Key ID' },
          { path: 'C:x', line: 3, what: 'Private key' },
        ],
        skipped: [
          'big.sql (larger than 5242880 bytes)',
          'a.ts (cannot be read: git failed)',
        ],
      },
    },
    {
      name: 'a clean scan',
      text: 'No secrets found in staged changes (3 files).\n',
      want: { finished: true, secrets: [], skipped: [] },
    },
    {
      name: 'a binary file is not a gap',
      text: 'Not scanned: img/logo.png (binary file)\nNo secrets found in staged changes (0 files).\n',
      want: { finished: true, secrets: [], skipped: [] },
    },
    {
      name: 'help text of a CLI without the command is not a clean scan',
      text: 'Local, in-process secret scanning.\n\nUsage:\n  nullify secrets [command]\n',
      want: { finished: false, secrets: [], skipped: [] },
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(parseStagedScan(tc.text), tc.want),
    );
  }
});

describe('workingLine', () => {
  const diff = [
    '@@ -2,0 +3,2 @@',
    '+x',
    '+y',
    '@@ -5 +7 @@',
    '-old',
    '+new',
    '@@ -8,2 +9,0 @@',
    '-gone',
    '-gone',
  ].join('\n');
  const cases: {
    name: string;
    line: number;
    want: { line: number; edited: boolean };
  }[] = [
    { name: 'before every change', line: 2, want: { line: 2, edited: false } },
    { name: 'after an insertion', line: 3, want: { line: 5, edited: false } },
    { name: 'on a changed line', line: 5, want: { line: 7, edited: true } },
    { name: 'on a deleted line', line: 9, want: { line: 9, edited: true } },
    { name: 'after a deletion', line: 10, want: { line: 10, edited: false } },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(workingLine(parseHunks(diff), tc.line), tc.want),
    );
  }
});

const SIGNED_OUT_TEXT =
  'You are signed out, so the staged packages were not checked against your package policy. Run "Nullify: Sign In" to check them.';

describe('stagedStatus', () => {
  const problem = { path: 'a', line: 1, level: 0, message: 'm' } as const;
  const cases: {
    name: string;
    result: StagedResult;
    want: StagedStatus | undefined;
  }[] = [
    {
      name: 'a clean staged change shows nothing',
      result: { problems: [], notChecked: [] },
      want: undefined,
    },
    {
      name: 'a check that did not run is said',
      result: { problems: [], notChecked: ['Why.'] },
      want: {
        text: '$(shield) Staged change not fully checked',
        tooltip: 'Why.',
        alert: false,
      },
    },
    {
      name: 'problems',
      result: { problems: [problem, problem], notChecked: [] },
      want: {
        text: '$(shield) 2 staged problems',
        tooltip:
          'Nullify found 2 problems in the change you are about to commit.',
        alert: true,
      },
    },
    {
      name: 'a problem does not hide a check that did not run',
      result: { problems: [problem], notChecked: ['Why.'] },
      want: {
        text: '$(shield) 1 staged problem, not fully checked',
        tooltip:
          'Nullify found 1 problem in the change you are about to commit.\nWhy.',
        alert: true,
      },
    },
    {
      name: 'signed out is said without an alert',
      result: { problems: [], notChecked: [], signedOut: true },
      want: {
        text: '$(shield) Staged packages: sign in to check',
        tooltip: SIGNED_OUT_TEXT,
        alert: false,
      },
    },
    {
      name: 'signed out does not make a problem read as a failed check',
      result: { problems: [problem], notChecked: [], signedOut: true },
      want: {
        text: '$(shield) 1 staged problem',
        tooltip: `Nullify found 1 problem in the change you are about to commit.\n${SIGNED_OUT_TEXT}`,
        alert: true,
      },
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(stagedStatus(tc.result), tc.want),
    );
  }
});

describe('commitHookMissing', () => {
  const cases: { name: string; status: string; want: boolean }[] = [
    {
      name: 'no hook',
      status: 'Git hooks folder: /r\n  pre-commit: not installed\n',
      want: true,
    },
    {
      name: 'installed',
      status: '  pre-commit: installed\n  pre-push: not installed\n',
      want: false,
    },
    { name: 'no output', status: '', want: false },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.strictEqual(commitHookMissing(tc.status), tc.want),
    );
  }
});

describe('the text about Git hooks', () => {
  const [commit, push] = HOOK_CHOICES;
  const guide = readFileSync(
    path.join(__dirname, '..', 'media', 'walkthrough', 'commit.md'),
    'utf8',
  );

  test('the push hook says that it can use credits, and is not preselected', () => {
    assert.match(push.detail, /^Uses credits .* AI review/);
    assert.ok(push.detail.length <= 85, 'the picker cuts a longer detail');
    assert.match(guide, /AI review .* \*\*uses credits\*\*/);
    assert.deepStrictEqual([commit.picked, push.picked], [true, false]);
  });

  test('the commit hook is not promised without a sign-in and a policy', () => {
    for (const text of [HOOK_OFFER, commit.detail, guide]) {
      assert.match(text, /workspace Git policy, while you are signed in/);
      assert.doesNotMatch(text, /every commit/);
    }
  });
});

// A real repository with two staged files: package.json, which adds a blocked
// package to an earlier version, and a config file with a secret. The config
// file then changes in the working copy, so its staged line 2 is now line 3.
async function repository(): Promise<{ root: string; state: string }> {
  const root = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'nullify-')));
  const git = (...args: string[]): void => {
    execFileSync('git', ['-C', root, ...args], { stdio: 'pipe' });
  };
  const signal = new AbortController().signal;
  const manifest = (deps: Record<string, string>): string =>
    JSON.stringify({ name: 'app', dependencies: deps }, null, 2);

  git('init', '-q');
  writeFileSync(path.join(root, 'package.json'), manifest({ kept: '1.0.0' }));
  git('add', '.');
  const [earlier] = parseRaw(await stagedState(runGit, root, signal));
  writeFileSync(
    path.join(root, 'package.json'),
    manifest({ kept: '1.0.0', evil: '6.6.6' }),
  );
  writeFileSync(
    path.join(root, 'config.ts'),
    'const a = 1;\nconst key = "";\n',
  );
  git('add', '.');
  writeFileSync(
    path.join(root, 'config.ts'),
    '// new\nconst a = 1;\nconst key = "";\n',
  );

  // The earlier version is a staged copy, not a commit, so the state names it
  // as the base of package.json here.
  const [config, app] = parseRaw(await stagedState(runGit, root, signal));
  const state = [
    `:000000 100644 ${ZERO} ${config?.blob} A`,
    'config.ts',
    `:100644 100644 ${earlier?.blob} ${app?.blob} M`,
    'package.json',
    '',
  ].join('\0');
  return { root, state };
}

const DENY = {
  schemaVersion: 1,
  packages: [
    {
      ecosystem: 'npm',
      name: 'evil',
      version: '6.6.6',
      verdict: 'deny',
      source: 'policy',
      reasons: ['Published less than 7 days ago'],
      requestable: true,
    },
  ],
};
const UNAVAILABLE = {
  schemaVersion: 1,
  packages: [{ verdict: 'unknown', source: 'unavailable' }],
};

describe('checkStaged on a real repository', () => {
  const fixture = repository();
  const secret = {
    stdout: '',
    stderr:
      'config.ts:2: AWS Access Key ID\n1 secret found in staged changes.\n',
  };
  const clean = {
    stdout: '',
    stderr: 'No secrets found in staged changes (2 files).\n',
  };
  const secretProblem =
    'config.ts:3 A secret is staged for commit: AWS Access Key ID. Remove it, or move it to an environment variable or a secret store.';
  const cases: {
    name: string;
    scan: () => Promise<RunOutput>;
    policy: unknown;
    packages: PackageCheck;
    wantSignedOut: boolean;
    wantProblems: string[];
    wantNotChecked: RegExp[];
    wantAsked: string[];
  }[] = [
    {
      name: 'a secret and a newly added blocked package',
      scan: () => Promise.resolve(secret),
      policy: DENY,
      packages: 'on',
      wantSignedOut: false,
      wantProblems: [
        secretProblem,
        "package.json:5 Staged for commit: Your organisation's package firewall blocks evil 6.6.6. Published less than 7 days ago.",
      ],
      wantNotChecked: [],
      wantAsked: ['npm:evil@6.6.6'],
    },
    {
      name: 'signed out checks only secrets, and says so',
      scan: () => Promise.resolve(secret),
      policy: DENY,
      packages: 'signed-out',
      wantSignedOut: true,
      wantProblems: [secretProblem],
      wantNotChecked: [],
      wantAsked: [],
    },
    {
      name: 'a package check that the user turned off is not mentioned',
      scan: () => Promise.resolve(clean),
      policy: DENY,
      packages: 'off',
      wantSignedOut: false,
      wantProblems: [],
      wantNotChecked: [],
      wantAsked: [],
    },
    {
      name: 'a scan that failed is not clean',
      scan: () => Promise.reject(new CliError('timeout', '')),
      policy: { schemaVersion: 1, packages: [] },
      packages: 'on',
      wantSignedOut: false,
      wantProblems: [],
      wantNotChecked: [/^Staged files were not scanned for secrets/],
      wantAsked: ['npm:evil@6.6.6'],
    },
    {
      name: 'a policy that did not answer is not clean',
      scan: () => Promise.resolve(clean),
      policy: UNAVAILABLE,
      packages: 'on',
      wantSignedOut: false,
      wantProblems: [],
      wantNotChecked: [/1 package was not checked against your package policy/],
      wantAsked: ['npm:evil@6.6.6'],
    },
  ];
  for (const tc of cases) {
    test(tc.name, async () => {
      const { root, state } = await fixture;
      const signal = new AbortController().signal;
      const asked: string[] = [];
      const answers = new Map<string, () => unknown>([
        ['api', () => ({ results: [] })],
        ['packages', () => tc.policy],
      ]);
      const got = await checkStaged(state, {
        cli: {
          runBoth: tc.scan,
          json: (args) => {
            asked.push(...args.filter((a) => a.startsWith('npm:')));
            return Promise.resolve(answers.get(args[0] ?? '')?.());
          },
        },
        git: runGit,
        root,
        packages: tc.packages,
        signal,
      });
      assert.deepStrictEqual(
        got.problems.map((p) => `${p.path}:${p.line} ${p.message}`),
        tc.wantProblems,
      );
      assert.strictEqual(got.notChecked.length, tc.wantNotChecked.length);
      tc.wantNotChecked.forEach((want, i) =>
        assert.match(got.notChecked[i] ?? '', want),
      );
      assert.strictEqual(got.signedOut, tc.wantSignedOut);
      assert.deepStrictEqual(asked, tc.wantAsked);
    });
  }

  test('the state changes with the staged content, not the working copy', async () => {
    const { root } = await fixture;
    const signal = new AbortController().signal;
    const first = await stagedState(runGit, root, signal);
    writeFileSync(path.join(root, 'config.ts'), 'const other = 1;\n');
    assert.strictEqual(await stagedState(runGit, root, signal), first);
    execFileSync('git', ['-C', root, 'add', 'config.ts']);
    assert.notStrictEqual(await stagedState(runGit, root, signal), first);
  });
});

describe('scmRoot', () => {
  const base = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'nullify-')));
  const web = path.join(base, 'web');
  const nested = path.join(web, 'libs', 'shared');
  const plain = path.join(base, 'plain');
  for (const dir of [nested, plain, path.join(web, 'src')]) {
    mkdirSync(dir, { recursive: true });
  }
  for (const dir of [web, nested]) {
    execFileSync('git', ['init', '-q', dir]);
  }
  const group = (...files: string[]) => ({
    id: 'index',
    resourceStates: files.map((fsPath) => ({ resourceUri: { fsPath } })),
  });
  const cases: { name: string; from: unknown; want: string | undefined }[] = [
    { name: 'the command palette', from: undefined, want: undefined },
    { name: 'a provider', from: { rootUri: { fsPath: web } }, want: web },
    { name: 'a group', from: group(path.join(web, 'src', 'a.ts')), want: web },
    {
      name: 'a file in a deleted folder',
      from: group(path.join(web, 'gone', 'deep', 'a.ts')),
      want: web,
    },
    {
      name: 'a file of a nested repository',
      from: group(path.join(nested, 'a.ts')),
      want: nested,
    },
    { name: 'a submodule entry of the parent', from: group(nested), want: web },
    { name: 'an empty group', from: group(), want: '' },
    {
      name: 'a file outside every repository',
      from: group(path.join(plain, 'a.ts')),
      want: '',
    },
  ];
  for (const tc of cases) {
    test(tc.name, async () =>
      assert.strictEqual(await scmRoot(runGit, tc.from), tc.want),
    );
  }
});
