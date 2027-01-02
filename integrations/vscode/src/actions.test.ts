import * as assert from 'assert';
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, test } from 'node:test';

import {
  applyFileChange,
  fixFromRun,
  parseFixDiff,
  resolveFixTarget,
  type FileChange,
} from './autofix';
import type { NullifyFinding } from './findings';
import { buildReport, renderReport } from './report';
import { parseReview } from './review';

const ADDED = 0;
const REMOVED = 1;
const SAME = 2;

function change(
  header: string,
  lines: [number, string][],
  extra: Partial<FileChange> = {},
): FileChange {
  return {
    path: 'src/db.js',
    isNew: false,
    isDeleted: false,
    hunks: [
      {
        header,
        wholeRange: {
          lines: lines.map(([mode, content]) => ({ mode, content })),
        },
      },
    ],
    ...extra,
  };
}

const ORIGINAL = 'const a = 1;\nconst q = "SELECT " + id;\nrun(q);\n';

describe('applyFileChange', () => {
  const cases: {
    name: string;
    original: string;
    change: FileChange;
    want: ReturnType<typeof applyFileChange>;
  }[] = [
    {
      name: 'replaces a line between context lines',
      original: ORIGINAL,
      change: change('@@ -1,3 +1,3 @@', [
        [SAME, 'const a = 1;'],
        [REMOVED, 'const q = "SELECT " + id;'],
        [ADDED, 'const q = sql`SELECT ${id}`;'],
        [SAME, 'run(q);'],
      ]),
      want: {
        ok: true,
        content: 'const a = 1;\nconst q = sql`SELECT ${id}`;\nrun(q);\n',
      },
    },
    {
      name: 'keeps CRLF line endings',
      original: ORIGINAL.replace(/\n/g, '\r\n'),
      change: change('@@ -2,1 +2,1 @@', [
        [REMOVED, 'const q = "SELECT " + id;'],
        [ADDED, 'const q = 1;'],
      ]),
      want: {
        ok: true,
        content: 'const a = 1;\r\nconst q = 1;\r\nrun(q);\r\n',
      },
    },
    {
      name: 'refuses when a removed line differs from the local file',
      original: ORIGINAL.replace('id;', 'userId;'),
      change: change('@@ -2,1 +2,1 @@', [
        [REMOVED, 'const q = "SELECT " + id;'],
        [ADDED, 'x'],
      ]),
      want: {
        ok: false,
        reason:
          'the fix does not match your local copy of the file. Pull the latest changes, or open the fix in Nullify',
      },
    },
    {
      name: 'refuses a hunk past the end of the file',
      original: ORIGINAL,
      change: change('@@ -40,1 +40,1 @@', [[ADDED, 'x']]),
      want: {
        ok: false,
        reason: 'the fix does not match your local copy of the file',
      },
    },
    {
      name: 'creates a new file',
      original: '',
      change: change(
        '@@ -0,0 +1,2 @@',
        [
          [ADDED, 'line 1'],
          [ADDED, 'line 2'],
        ],
        { isNew: true },
      ),
      want: { ok: true, content: 'line 1\nline 2\n' },
    },
    {
      name: 'refuses an unknown line mode',
      original: ORIGINAL,
      change: change('@@ -1,1 +1,1 @@', [[7, 'const a = 1;']]),
      want: { ok: false, reason: 'the fix has a line Nullify cannot read' },
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(applyFileChange(tc.original, tc.change), tc.want),
    );
  }
});

describe('parseFixDiff', () => {
  const file = (origName: string, newName: string): unknown => ({
    origName,
    newName,
    header: '',
    mode: 0,
    hunks: [],
  });
  const cases: {
    name: string;
    data: unknown;
    want: string[] | undefined;
    wantThrow?: RegExp;
  }[] = [
    {
      name: 'strips the a/ and b/ prefixes',
      data: { diffs: [file('a/src/x.go', 'b/src/x.go')] },
      want: ['src/x.go'],
    },
    { name: 'no diffs is no proposal', data: { diffs: [] }, want: undefined },
    {
      name: 'a path outside the repository is refused',
      data: { diffs: [file('a/../../.ssh/config', 'b/../../.ssh/config')] },
      want: undefined,
      wantThrow: /outside the repository/,
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => {
      const run = (): string[] | undefined =>
        parseFixDiff(tc.data)?.files.map((f) => f.path);
      assert.deepStrictEqual(
        tc.wantThrow ? assert.throws(run, tc.wantThrow) : run(),
        tc.want,
      );
    });
  }
  test('fixFromRun reads the diff of a fix run', () => {
    assert.deepStrictEqual(
      fixFromRun({
        state: 'completed',
        diff: { diffs: [file('a/a.py', 'b/a.py')] },
      })?.files.map((f) => f.path),
      ['a.py'],
    );
  });
});

describe('parseReview', () => {
  const cases: { name: string; data: unknown; want: unknown }[] = [
    {
      name: 'a finding and a local secret become issues, and no rule id is shown',
      data: {
        version: 1,
        finished: true,
        summary: 'One blocking issue.',
        notChecked: 'Runtime config.',
        findings: [
          {
            id: 'r1',
            file: 'src/db.js',
            line: 4,
            endLine: 6,
            severity: 'HIGH',
            confidence: 'MEDIUM',
            category: 'sqli',
            title: 'SQL injection',
            explanation: 'id flows into the query.',
            exploit: 'GET /u?id=1 OR 1=1',
            evidence: [],
          },
          {
            id: 'r2',
            file: '../outside.js',
            line: 1,
            severity: 'LOW',
            confidence: 'LOW',
            title: 'x',
          },
        ],
        localSecrets: [
          { ruleId: 'aws-access-token', file: 'config.yml', line: 2 },
        ],
      },
      want: {
        finished: true,
        summary: 'One blocking issue.',
        notChecked: 'Runtime config.',
        issues: [
          {
            path: 'src/db.js',
            startLine: 4,
            endLine: 6,
            level: 0,
            message:
              'SQL injection (high severity, medium confidence)\nid flows into the query.\n\nGET /u?id=1 OR 1=1',
          },
          {
            path: 'config.yml',
            startLine: 2,
            endLine: 2,
            level: 0,
            message:
              'A secret is on an added line. Remove it and rotate it before you push.',
          },
        ],
      },
    },
    {
      name: 'an unfinished review with nothing found',
      data: {
        finished: false,
        summary: '',
        notChecked: '',
        findings: null,
        localSecrets: null,
      },
      want: { finished: false, summary: '', notChecked: '', issues: [] },
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.deepStrictEqual(parseReview(tc.data), tc.want));
  }
});

describe('triage report webview', () => {
  const finding: NullifyFinding = {
    id: 'f-1',
    type: 'sast',
    typeLabel: 'Code',
    title: 'SQL injection',
    severity: 'high',
    priority: 'URGENT',
    path: 'src/db.js',
    startLine: 10,
    endLine: 10,
    cwe: 'CWE-89',
    summary: '',
    packageName: '',
    autofixable: false,
    triaged: true,
  };
  const triage = {
    triageStatus: 'completed',
    finding: {
      triage: {
        title: 'Injected <script>alert(1)</script>',
        descriptionSummary: 'User input reaches the query.',
        thoughts: 'INTERNAL agent reasoning',
        agentVersion: 'glm-5.3-flash',
        exploitability: {
          label: 'EASY',
          title: 'Public endpoint',
          description: 'No auth.',
          confidence: 'HIGH',
          unknowns: ['WAF rules'],
        },
        investigationUnknowns: ['Runtime config'],
      },
    },
  };
  const html = renderReport(
    buildReport(finding, triage),
    'n0nce',
    'vscode-resource:',
  );
  const cases: { name: string; check: (h: string) => boolean }[] = [
    {
      name: 'the CSP blocks every script',
      check: (h) =>
        h.includes("script-src 'none'") && h.includes("default-src 'none'"),
    },
    {
      name: 'the only style is the nonced one',
      check: (h) =>
        h.includes(`style-src 'nonce-n0nce'`) && !h.includes('unsafe-inline'),
    },
    {
      name: 'server text is escaped',
      check: (h) =>
        h.includes('&lt;script&gt;alert(1)&lt;/script&gt;') &&
        !h.includes('<script>'),
    },
    {
      name: 'internal fields are never shown',
      check: (h) =>
        !h.includes('INTERNAL agent reasoning') && !h.includes('glm-5.3-flash'),
    },
    {
      name: 'reader fields are shown',
      check: (h) =>
        h.includes('User input reaches the query.') &&
        h.includes('Not known: WAF rules'),
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.strictEqual(tc.check(html), true));
  }
});

describe('resolveFixTarget', { skip: process.platform === 'win32' }, () => {
  const base = mkdtempSync(path.join(os.tmpdir(), 'nullify-fix-test-'));
  const root = path.join(base, 'repo');
  const outside = path.join(base, 'home');
  mkdirSync(path.join(root, 'src'), { recursive: true });
  mkdirSync(outside);
  writeFileSync(path.join(root, 'src', 'db.js'), 'x');
  symlinkSync(outside, path.join(root, 'cfg'));
  const cases: { name: string; rel: string; isNew: boolean; want: unknown }[] =
    [
      {
        name: 'an existing file',
        rel: 'src/db.js',
        isNew: false,
        want: { ok: true, abs: path.join(root, 'src', 'db.js'), exists: true },
      },
      {
        name: 'a new file in a new folder',
        rel: 'src/new/a.js',
        isNew: true,
        want: {
          ok: true,
          abs: path.join(root, 'src', 'new', 'a.js'),
          exists: false,
        },
      },
      {
        name: 'a new file that already exists',
        rel: 'src/db.js',
        isNew: true,
        want: {
          ok: false,
          reason: 'the fix creates a file that already exists',
        },
      },
      {
        name: 'a file through a link that leaves the repository',
        rel: 'cfg/.zshrc',
        isNew: false,
        want: {
          ok: false,
          reason: 'the path leaves the repository through a link',
        },
      },
      {
        name: 'a git hook',
        rel: '.git/hooks/pre-commit',
        isNew: true,
        want: { ok: false, reason: 'the fix changes git internals' },
      },
      {
        name: 'a Windows alias of .git with a trailing dot',
        rel: '.git./hooks/pre-commit',
        isNew: true,
        want: { ok: false, reason: 'the fix changes git internals' },
      },
      {
        name: 'the Windows short name of .git',
        rel: 'GIT~1/config',
        isNew: false,
        want: { ok: false, reason: 'the fix changes git internals' },
      },
      {
        name: 'an NTFS stream alias of .git',
        rel: '.git::$INDEX_ALLOCATION/config',
        isNew: false,
        want: { ok: false, reason: 'the path names a file stream or drive' },
      },
      {
        name: 'a path that is too long',
        rel: `${'.'.repeat(40_000)}x`,
        isNew: true,
        want: { ok: false, reason: 'the path is too long' },
      },
      {
        name: 'a parent path',
        rel: '../home/x',
        isNew: true,
        want: { ok: false, reason: 'the path is outside the repository' },
      },
    ];
  for (const tc of cases) {
    test(tc.name, async () =>
      assert.deepStrictEqual(
        await resolveFixTarget(root, tc.rel, tc.isNew),
        tc.want,
      ),
    );
  }
});
