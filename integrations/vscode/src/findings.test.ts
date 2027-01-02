import * as assert from 'assert';
import { describe, test } from 'node:test';

import {
  applyFilter,
  DEFAULT_FILTER,
  normalizeFinding,
  normalizeRepoPath,
  parseFindingsList,
  type NullifyFinding,
} from './findings';
import { findingHover, findingMessage, parseSecretHits } from './presentation';

const SAST_ROW = {
  id: 'f-1',
  type: 'Code',
  title: 'SQL injection',
  aiTitle: 'User id reaches a SQL query unescaped',
  severity: 'HIGH',
  priorityLabel: 'MEDIUM',
  effectivePriority: 'URGENT',
  filePath: 'src/db.js',
  startLine: 10,
  endLine: 12,
  cwe: 'CWE-89',
  summary: 'The id parameter is concatenated into the query.',
  ruleId: 'javascript.sequelize.security.audit.sequelize-injection-express',
  ruleUrl: 'https://semgrep.dev/r/x',
  scanType: 'semgrep',
  isAutoFixable: true,
  triageEnd: '2026-12-01T00:00:00Z',
};

const SAST_WANT: NullifyFinding = {
  id: 'f-1',
  type: 'sast',
  typeLabel: 'Code',
  title: 'User id reaches a SQL query unescaped',
  severity: 'high',
  priority: 'URGENT',
  path: 'src/db.js',
  startLine: 10,
  endLine: 12,
  cwe: 'CWE-89',
  summary: 'The id parameter is concatenated into the query.',
  packageName: '',
  autofixable: true,
  triaged: true,
};

describe('normalizeFinding', () => {
  const cases: {
    name: string;
    row: unknown;
    want: NullifyFinding | undefined;
  }[] = [
    {
      name: 'keeps Nullify fields and drops the rule id and engine',
      row: SAST_ROW,
      want: SAST_WANT,
    },
    {
      name: 'a dependency finding maps its manifest path',
      row: {
        id: 'd-1',
        type: 'Dependencies',
        title: 'lodash',
        severity: 'critical',
        packageFilePath: './package.json',
        line: 7,
        package: 'lodash',
      },
      want: {
        id: 'd-1',
        type: 'sca_dependencies',
        typeLabel: 'Dependency',
        title: 'lodash',
        severity: 'critical',
        priority: 'UNKNOWN',
        path: 'package.json',
        startLine: 7,
        endLine: 7,
        cwe: '',
        summary: '',
        packageName: 'lodash',
        autofixable: false,
        triaged: false,
      },
    },
    {
      name: 'an allowlisted finding is skipped',
      row: { ...SAST_ROW, isAllowlisted: true },
      want: undefined,
    },
    {
      name: 'a resolved finding is skipped',
      row: { ...SAST_ROW, isResolved: true },
      want: undefined,
    },
    {
      name: 'an unknown type is skipped',
      row: { ...SAST_ROW, type: 'Semgrep' },
      want: undefined,
    },
    {
      name: 'an id that reads as a flag is skipped',
      row: { ...SAST_ROW, id: '--host=evil' },
      want: undefined,
    },
    {
      name: 'a path that leaves the repository is not file-mapped',
      row: { ...SAST_ROW, filePath: '../../etc/passwd' },
      want: { ...SAST_WANT, path: '' },
    },
    {
      name: 'a CWE that is not a CWE id is dropped',
      row: { ...SAST_ROW, cwe: '<img src=x>' },
      want: { ...SAST_WANT, cwe: '' },
    },
    {
      name: 'an end line before the start line becomes the start line',
      row: { ...SAST_ROW, endLine: 3 },
      want: { ...SAST_WANT, endLine: 10 },
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(normalizeFinding(tc.row), tc.want),
    );
  }
});

describe('normalizeRepoPath', () => {
  const cases: [string, string][] = [
    ['src/a.go', 'src/a.go'],
    ['./src/a.go', 'src/a.go'],
    ['/src/a.go', 'src/a.go'],
    ['src\\win\\a.go', 'src/win/a.go'],
    ['a/../b.go', 'b.go'],
    ['../x', ''],
    ['a/../../x', ''],
    ['', ''],
  ];
  for (const [input, want] of cases) {
    test(JSON.stringify(input), () =>
      assert.strictEqual(normalizeRepoPath(input), want),
    );
  }
});

describe('parseFindingsList and applyFilter', () => {
  const page = parseFindingsList({
    total: 3,
    truncated: false,
    findings: [
      { ...SAST_ROW, id: 'a', effectivePriority: 'LOW' },
      { ...SAST_ROW, id: 'b', effectivePriority: 'URGENT', severity: 'medium' },
      {
        ...SAST_ROW,
        id: 'c',
        effectivePriority: 'URGENT',
        severity: 'critical',
      },
      { ...SAST_ROW, id: 'd', effectivePriority: 'FALSE_POSITIVE' },
      'not an object',
    ],
  });
  const cases: {
    name: string;
    filter: typeof DEFAULT_FILTER;
    want: string[];
  }[] = [
    {
      name: 'default hides false positives and orders by priority then severity',
      filter: DEFAULT_FILTER,
      want: ['c', 'b', 'a'],
    },
    {
      name: 'a priority filter',
      filter: { priorities: ['LOW'], types: [] },
      want: ['a'],
    },
    {
      name: 'a type filter with no match',
      filter: { priorities: DEFAULT_FILTER.priorities, types: ['secrets'] },
      want: [],
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(
        applyFilter(page.findings, tc.filter).map((f) => f.id),
        tc.want,
      ),
    );
  }
});

describe('presentation', () => {
  test('the message names priority, severity, title and CWE', () => {
    assert.strictEqual(
      findingMessage(SAST_WANT),
      'Urgent, high severity: User id reaches a SQL query unescaped (CWE-89)',
    );
  });
  test('the hover escapes server text so it cannot add links or HTML', () => {
    const hover = findingHover({
      ...SAST_WANT,
      title: '[click](command:x) <img src=x>',
    });
    assert.strictEqual(
      hover.split('\n')[0],
      '**Nullify: \\[click\\]\\(command\\:x\\) \\<img src=x\\>**',
    );
  });
  const hits: { name: string; data: unknown; want: unknown }[] = [
    { name: 'not an array', data: { findings: [] }, want: [] },
    {
      name: 'a secret keeps its location and drops anything else',
      data: [
        {
          detectorClass: 'Secret',
          severity: 'high',
          startLine: 3,
          endLine: 3,
          startColumn: 5,
          endColumn: 24,
          cwe: 'CWE-798',
          message: 'Hardcoded secret detected: AWS Access Key',
          fingerprint: 'x',
        },
      ],
      want: [
        {
          startLine: 3,
          endLine: 3,
          startColumn: 5,
          endColumn: 24,
          message: 'Hardcoded secret detected: AWS Access Key (CWE-798)',
          level: 0,
        },
      ],
    },
    {
      name: 'a row with no line is skipped',
      data: [{ message: 'x' }],
      want: [],
    },
  ];
  for (const tc of hits) {
    test(`parseSecretHits: ${tc.name}`, () =>
      assert.deepStrictEqual(parseSecretHits(tc.data), tc.want));
  }
});
