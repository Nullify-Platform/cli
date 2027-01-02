import * as assert from 'assert';
import { describe, test } from 'node:test';

import {
  changedDependencies,
  manifestKind,
  parseManifest,
  type Dependency,
  type ManifestKind,
} from './manifests';
import {
  batchRequest,
  policyCheckArgs,
  verdicts,
  withPolicyDenials,
} from './packages';

type Row = Pick<
  Dependency,
  'ecosystem' | 'name' | 'version' | 'exact' | 'line'
>;

function rows(deps: Dependency[]): Row[] {
  return deps.map(({ ecosystem, name, version, exact, line }) => ({
    ecosystem,
    name,
    version,
    exact,
    line,
  }));
}

const PACKAGE_JSON = `{
  "name": "app",
  "scripts": { "dependencies": "not a section" },
  "dependencies": {
    "lodash": "4.17.21",
    "@scope/pkg": "^1.2",
    "local": "file:../local",
    "tagged": "latest"
  },
  "devDependencies": {
    "typescript": "~5.4.0"
  },
  "config": {
    "dependencies": { "ignored": "1.0.0" }
  }
}`;

const REQUIREMENTS = `# pinned
requests==2.31.0
Django>=4.2,<5  # web
-r other.txt
flask
git+https://github.com/x/y.git#egg=y
uvicorn[standard]~=0.30.0
`;

const PYPROJECT = `[project]
name = "svc"
dependencies = [
  "httpx==0.27.0",
  "pydantic>=2.6",
]

[project.optional-dependencies]
dev = ["pytest==8.0.0"]

[tool.poetry.dependencies]
python = "^3.11"
fastapi = "^0.110.0"
sqlalchemy = { version = "2.0.29", extras = ["asyncio"] }
`;

const GO_MOD = `module example.com/app

go 1.22

require github.com/google/uuid v1.6.0

require (
\tgolang.org/x/net v0.24.0 // indirect
\tgithub.com/stretchr/testify v1.9.0
)
`;

const CARGO = `[package]
name = "app"

[dependencies]
serde = "1.0"
tokio = { version = "=1.37.0", features = ["full"] }
local = { path = "../local" }

[dev-dependencies]
proptest = "^1.4.0"

[[bin]]
name = "app-cli"
path = "src/cli.rs"
`;

describe('parseManifest', () => {
  const cases: {
    name: string;
    kind: ManifestKind;
    text: string;
    want: Row[];
  }[] = [
    {
      name: 'package.json dependency sections only',
      kind: 'package.json',
      text: PACKAGE_JSON,
      want: [
        {
          ecosystem: 'npm',
          name: 'lodash',
          version: '4.17.21',
          exact: true,
          line: 5,
        },
        {
          ecosystem: 'npm',
          name: '@scope/pkg',
          version: '1.2.0',
          exact: false,
          line: 6,
        },
        {
          ecosystem: 'npm',
          name: 'local',
          version: undefined,
          exact: false,
          line: 7,
        },
        {
          ecosystem: 'npm',
          name: 'tagged',
          version: undefined,
          exact: false,
          line: 8,
        },
        {
          ecosystem: 'npm',
          name: 'typescript',
          version: '5.4.0',
          exact: false,
          line: 11,
        },
      ],
    },
    {
      name: 'requirements.txt skips options, URLs and comments',
      kind: 'requirements',
      text: REQUIREMENTS,
      want: [
        {
          ecosystem: 'pypi',
          name: 'requests',
          version: '2.31.0',
          exact: true,
          line: 2,
        },
        {
          ecosystem: 'pypi',
          name: 'Django',
          version: '4.2',
          exact: false,
          line: 3,
        },
        {
          ecosystem: 'pypi',
          name: 'flask',
          version: undefined,
          exact: false,
          line: 5,
        },
        {
          ecosystem: 'pypi',
          name: 'uvicorn',
          version: '0.30.0',
          exact: false,
          line: 7,
        },
      ],
    },
    {
      name: 'pyproject.toml PEP 621 and Poetry',
      kind: 'pyproject',
      text: PYPROJECT,
      want: [
        {
          ecosystem: 'pypi',
          name: 'httpx',
          version: '0.27.0',
          exact: true,
          line: 4,
        },
        {
          ecosystem: 'pypi',
          name: 'pydantic',
          version: '2.6',
          exact: false,
          line: 5,
        },
        {
          ecosystem: 'pypi',
          name: 'pytest',
          version: '8.0.0',
          exact: true,
          line: 9,
        },
        {
          ecosystem: 'pypi',
          name: 'fastapi',
          version: '0.110.0',
          exact: false,
          line: 13,
        },
        {
          ecosystem: 'pypi',
          name: 'sqlalchemy',
          version: '2.0.29',
          exact: true,
          line: 14,
        },
      ],
    },
    {
      name: 'go.mod single and block requires',
      kind: 'go.mod',
      text: GO_MOD,
      want: [
        {
          ecosystem: 'go',
          name: 'github.com/google/uuid',
          version: 'v1.6.0',
          exact: true,
          line: 5,
        },
        {
          ecosystem: 'go',
          name: 'golang.org/x/net',
          version: 'v0.24.0',
          exact: true,
          line: 8,
        },
        {
          ecosystem: 'go',
          name: 'github.com/stretchr/testify',
          version: 'v1.9.0',
          exact: true,
          line: 9,
        },
      ],
    },
    {
      name: 'Cargo.toml skips path dependencies',
      kind: 'cargo',
      text: CARGO,
      want: [
        {
          ecosystem: 'crates.io',
          name: 'serde',
          version: '1.0.0',
          exact: false,
          line: 5,
        },
        {
          ecosystem: 'crates.io',
          name: 'tokio',
          version: '1.37.0',
          exact: true,
          line: 6,
        },
        {
          ecosystem: 'crates.io',
          name: 'proptest',
          version: '1.4.0',
          exact: false,
          line: 10,
        },
      ],
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(rows(parseManifest(tc.kind, tc.text)), tc.want),
    );
  }
});

describe('manifestKind', () => {
  const cases: [string, ManifestKind | undefined][] = [
    ['/r/package.json', 'package.json'],
    ['/r/requirements-dev.txt', 'requirements'],
    ['/r/requirements.txt', 'requirements'],
    ['/r/pyproject.toml', 'pyproject'],
    ['/r/go.mod', 'go.mod'],
    ['/r/Cargo.toml', 'cargo'],
    ['/r/package-lock.json', undefined],
    ['/r/notes.txt', undefined],
  ];
  for (const [p, want] of cases) {
    test(p, () => assert.strictEqual(manifestKind(p), want));
  }
});

describe('changedDependencies', () => {
  const base = parseManifest(
    'requirements',
    'requests==2.31.0\nflask==3.0.0\n',
  );
  const cases: {
    name: string;
    text: string;
    base: Dependency[] | undefined;
    want: string[];
  }[] = [
    {
      name: 'an unchanged file has no changes',
      text: 'requests==2.31.0\nflask==3.0.0\n',
      base,
      want: [],
    },
    {
      name: 'a bumped and an added package',
      text: 'requests==2.32.0\nflask==3.0.0\nhttpx==0.27.0\n',
      base,
      want: ['requests', 'httpx'],
    },
    {
      name: 'a moved line is not a change',
      text: 'flask==3.0.0\n\nrequests==2.31.0\n',
      base,
      want: [],
    },
    {
      name: 'a name in another case and separator is the same package',
      text: 'Requests==2.31.0\nFlask==3.0.0\n',
      base,
      want: [],
    },
    {
      name: 'a new file changes everything',
      text: 'requests==2.31.0\n',
      base: undefined,
      want: ['requests'],
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(
        changedDependencies(
          parseManifest('requirements', tc.text),
          tc.base,
        ).map((d) => d.name),
        tc.want,
      ),
    );
  }
});

describe('package verdicts', () => {
  const deps = parseManifest(
    'requirements',
    'evil==1.0.0\nold==1.0.0\nnew==9.9.9\nok==1.0.0\nmine==1.0.0\nflask\n' +
      'tier1==1.0.0\nodd==1.0.0\nweak==1.0.0\ncleared==1.0.0\nkept==1.0.0\n',
  );
  const data = {
    results: [
      {
        ecosystem: 'pypi',
        name: 'evil',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        isMalicious: true,
      },
      {
        ecosystem: 'pypi',
        name: 'old',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        vulnerabilities: [
          { advisoryId: 'GHSA-xxxx', severity: 'high', fixedVersion: '1.0.1' },
        ],
      },
      {
        ecosystem: 'pypi',
        name: 'new',
        version: '9.9.9',
        found: false,
        analysisStatus: 'unknown',
      },
      {
        ecosystem: 'pypi',
        name: 'ok',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        vulnerabilities: [],
      },
      {
        ecosystem: 'pypi',
        name: 'mine',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        allowlisted: true,
        allowlistReason: 'internal',
      },
      {
        ecosystem: 'pypi',
        name: 'tier1',
        version: '1.0.0',
        found: true,
        analysisStatus: 'tier1_complete',
        vulnerabilities: [],
      },
      {
        ecosystem: 'pypi',
        name: 'odd',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        malwareVerdict: 'suspicious',
      },
      {
        ecosystem: 'pypi',
        name: 'weak',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        malwareVerdict: 'inconclusive',
      },
      {
        ecosystem: 'pypi',
        name: 'cleared',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        malwareVerdict: 'benign',
      },
      {
        ecosystem: 'pypi',
        name: 'kept',
        version: '1.0.0',
        found: true,
        analysisStatus: 'complete',
        allowlisted: true,
        allowlistReason: 'vendor fix due in March',
        vulnerabilities: [{ advisoryId: 'CVE-2026-0001', isKev: true }],
      },
    ],
  };
  test('each dependency gets one verdict, and unknown is never clean', () => {
    assert.deepStrictEqual(
      verdicts(deps, data).map((v) => [v.dependency.name, v.kind, v.level]),
      [
        ['evil', 'malicious', 0],
        ['old', 'vulnerable', 0],
        ['new', 'unknown', 2],
        ['ok', 'clean', undefined],
        ['mine', 'allowlisted', 2],
        ['flask', 'unchecked', 3],
        ['tier1', 'pending', 2],
        ['odd', 'suspicious', 1],
        ['weak', 'unknown', 2],
        ['cleared', 'clean', undefined],
        ['kept', 'vulnerable', 0],
      ],
    );
  });
  test('an allowlisted vulnerable package names the allowlist', () => {
    assert.deepStrictEqual(
      verdicts(deps, data).find((v) => v.dependency.name === 'kept')?.message,
      'kept 1.0.0 has 1 known vulnerability. Your organisation allowlists it: vendor fix due in March.',
    );
  });
  test('the batch asks only about dependencies with a version', () => {
    const { asked, body } = batchRequest(deps);
    assert.deepStrictEqual(
      asked.map((d) => d.name),
      [
        'evil',
        'old',
        'new',
        'ok',
        'mine',
        'tier1',
        'odd',
        'weak',
        'cleared',
        'kept',
      ],
    );
    assert.deepStrictEqual(JSON.parse(body).packages[0], {
      ecosystem: 'pypi',
      name: 'evil',
      version: '1.0.0',
    });
  });
});

describe('hostile manifests parse in linear time', () => {
  const pad = ' '.repeat(2000);
  const mixed = [
    `a${pad}!`,
    `[${pad}x`,
    `"a":${pad}{${pad}`,
    `"a"${pad}:${pad}"`,
    `a${pad}=${pad}`,
    `require ${pad}x`,
    `a${'\t'.repeat(4000)}#`,
    `a${pad}[${pad}`,
    `x==${'1.'.repeat(2000)}`,
    `"${'\\a'.repeat(2000)}`,
  ].join('\n');
  const repeat = (line: string, count: number): string =>
    Array.from({ length: count }, () => line).join('\n');
  const longHeader = (prefix: string): string =>
    `[${prefix}${'a.'.repeat(2040)}]\n${repeat('a=1', 250_000)}`;
  const cases: { name: string; kind: ManifestKind; text: string }[] = [
    {
      name: 'mixed lines as package.json',
      kind: 'package.json',
      text: repeat(mixed, 20),
    },
    {
      name: 'mixed lines as requirements',
      kind: 'requirements',
      text: repeat(mixed, 20),
    },
    {
      name: 'mixed lines as pyproject',
      kind: 'pyproject',
      text: repeat(mixed, 20),
    },
    { name: 'mixed lines as go.mod', kind: 'go.mod', text: repeat(mixed, 20) },
    {
      name: 'mixed lines as Cargo.toml',
      kind: 'cargo',
      text: repeat(mixed, 20),
    },
    {
      name: 'package.json section openers with no close',
      kind: 'package.json',
      text: repeat(`"a":{${' '.repeat(4085)}x`, 255),
    },
    {
      name: 'package.json strings that never close',
      kind: 'package.json',
      text: repeat(`"${'\\a'.repeat(2040)}`, 255),
    },
    {
      name: 'a long Cargo table name over many lines',
      kind: 'cargo',
      text: longHeader('target.'),
    },
    {
      name: 'a long Poetry table name over many lines',
      kind: 'pyproject',
      text: longHeader('tool.poetry.group.'),
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => {
      const start = process.hrtime.bigint();
      parseManifest(tc.kind, tc.text);
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      assert.deepStrictEqual(
        { underCap: Buffer.byteLength(tc.text) <= 1024 * 1024, fast: ms < 500 },
        { underCap: true, fast: true },
        `${tc.name} took ${ms} ms`,
      );
    });
  }
});

describe('package firewall diagnostics', () => {
  const deps = parseManifest(
    'package.json',
    `{
    "dependencies": {
      "@scope/example": "1.2.3",
      "range": "^1.2.3",
      "clean": "1.2.3",
      "advisory": "1.2.3"
    }
  }`,
  );
  const intelligence = verdicts(deps, {
    results: [
      {
        ecosystem: 'npm',
        name: '@scope/example',
        version: '1.2.3',
        allowlisted: true,
      },
      {
        ecosystem: 'npm',
        name: 'clean',
        version: '1.2.3',
        found: true,
        analysisStatus: 'complete',
      },
      {
        ecosystem: 'npm',
        name: 'advisory',
        version: '1.2.3',
        vulnerabilities: [{ advisoryId: 'EXAMPLE' }],
      },
    ],
  });
  const deny = {
    ecosystem: 'npm',
    name: '@scope/example',
    version: '1.2.3',
    source: 'policy',
    verdict: 'deny',
  };

  test('checks only exact supported dependency versions', () => {
    assert.deepStrictEqual(policyCheckArgs(deps), [
      'packages',
      'check',
      '--json',
      'npm:@scope/example@1.2.3',
      'npm:clean@1.2.3',
      'npm:advisory@1.2.3',
    ]);
  });

  test('reports an enforced deny over SCPM allowlist and preserves advisories', () => {
    const got = withPolicyDenials(intelligence, {
      schemaVersion: 1,
      packages: [
        deny,
        { ...deny, name: 'advisory' },
        { ...deny, name: 'range' },
        { ...deny, name: 'clean', version: '2.0.0' },
      ],
    });
    assert.deepStrictEqual(
      got.map((v) => v.kind),
      ['policy-denied', 'unchecked', 'clean', 'policy-denied'],
    );
    assert.ok(got[0]);
    assert.strictEqual(got[0].level, 0);
    assert.match(got[0].message, /package firewall blocks/);
    assert.deepStrictEqual(got[3]?.advisories, ['EXAMPLE']);
  });

  test('keeps intelligence when policy is unavailable or advisory-only', () => {
    assert.deepStrictEqual(
      withPolicyDenials(intelligence, undefined),
      intelligence,
    );
    assert.deepStrictEqual(
      withPolicyDenials(intelligence, { schemaVersion: 2, packages: [deny] }),
      intelligence,
    );
    assert.deepStrictEqual(
      withPolicyDenials(intelligence, {
        schemaVersion: 1,
        packages: [
          { ...deny, source: 'unchecked' },
          { ...deny, verdict: 'warn' },
        ],
      }),
      intelligence,
    );
  });

  test('shows a confirmed deny without an SCPM result', () => {
    const got = withPolicyDenials(verdicts(deps, {}), {
      schemaVersion: 1,
      packages: [deny],
    });
    assert.strictEqual(got[0]?.kind, 'policy-denied');
  });
});
