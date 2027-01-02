import * as assert from 'assert';
import { describe, test } from 'node:test';

import {
  dashboardUrl,
  findingUrl,
  isValidHost,
  parseWhoami,
  type Account,
} from './account';
import { MAX_PROMPT_CHARS, parseOpenPromptUri } from './deeplink';
import { selectionPaste } from './paste';
import { FindingsStore } from './store';
import { escapeHtml, safeLine, safeText, truncate, truncateUtf8 } from './text';
import { parseThreats, threatAffects } from './threats';
import type { WorkspaceRepo } from './workspace';

describe('parseWhoami', () => {
  const cases: { name: string; data: unknown; want: Account }[] = [
    {
      name: 'a signed-in login',
      data: {
        host: 'acme.nullify.ai',
        authenticated: true,
        auth: 'login',
        org: 'acme (org_1)',
        expires_at: 1,
      },
      want: {
        signedIn: true,
        host: 'acme.nullify.ai',
        org: 'acme (org_1)',
        reason: '',
      },
    },
    {
      name: 'no credentials',
      data: {
        host: 'acme.nullify.ai',
        authenticated: false,
        error: 'no credentials found',
      },
      want: {
        signedIn: false,
        host: 'acme.nullify.ai',
        org: '',
        reason: 'no credentials found',
      },
    },
    {
      name: 'unreadable output',
      data: ['x'],
      want: {
        signedIn: false,
        host: '',
        org: '',
        reason: 'unreadable whoami output',
      },
    },
    {
      name: 'authenticated with no host is signed out',
      data: { authenticated: true },
      want: { signedIn: false, host: '', org: '', reason: '' },
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.deepStrictEqual(parseWhoami(tc.data), tc.want));
  }
});

describe('hosts and dashboard links', () => {
  const hosts: [string, boolean][] = [
    ['acme', true],
    ['acme.nullify.ai', true],
    ['https://api.nullify.example.com', true],
    ['--nullify-token=x', false],
    ['acme.nullify.ai?x=1', false],
    ['a b', false],
  ];
  for (const [h, want] of hosts) {
    test(`isValidHost(${h})`, () => assert.strictEqual(isValidHost(h), want));
  }
  const dash: [string, string, string | undefined][] = [
    ['acme.nullify.ai', '', 'https://app.acme.nullify.ai'],
    ['api.acme.nullify.ai', '', 'https://app.acme.nullify.ai'],
    ['api.nullify.example.com', '', 'https://nullify.example.com'],
    [
      'acme.nullify.ai',
      'https://dash.example.com/',
      'https://dash.example.com',
    ],
    ['acme.nullify.ai', 'javascript:alert(1)', undefined],
    ['', '', undefined],
  ];
  for (const [host, override, want] of dash) {
    test(`dashboardUrl(${host}, ${override})`, () =>
      assert.strictEqual(dashboardUrl(host, override), want));
  }
  test('findingUrl encodes the id', () =>
    assert.strictEqual(
      findingUrl('https://app.acme.nullify.ai', 'a&b'),
      'https://app.acme.nullify.ai/findings?id=a%26b',
    ));
});

describe('parseOpenPromptUri', () => {
  const cases: {
    name: string;
    path: string;
    query: string;
    want: { prompt: string } | undefined;
  }[] = [
    {
      name: 'a prompt',
      path: '/open',
      query: 'prompt=Review%20this%20repo',
      want: { prompt: 'Review this repo' },
    },
    {
      name: 'no prompt opens the chat',
      path: '/open',
      query: '',
      want: { prompt: '' },
    },
    {
      name: 'control and bidi characters are removed',
      path: '/open',
      query: 'prompt=a%1B%5B2Jb%E2%80%AEc',
      want: { prompt: 'a[2Jbc' },
    },
    {
      name: 'newlines become spaces so nothing is pushed out of view',
      path: '/open',
      query: 'prompt=a%0A%0A%0Ab%0D%0Ac',
      want: { prompt: 'a b c' },
    },
    {
      name: 'the longest prompt that is shown in full',
      path: '/open',
      query: `prompt=${'a'.repeat(MAX_PROMPT_CHARS)}`,
      want: { prompt: 'a'.repeat(MAX_PROMPT_CHARS) },
    },
    { name: 'another path', path: '/Open', query: 'prompt=x', want: undefined },
    {
      name: 'an unknown parameter',
      path: '/open',
      query: 'prompt=x&autoSubmit=1',
      want: undefined,
    },
    {
      name: 'a repeated prompt',
      path: '/open',
      query: 'prompt=a&prompt=b',
      want: undefined,
    },
    {
      name: 'a prompt that is too long',
      path: '/open',
      query: `prompt=${'a'.repeat(MAX_PROMPT_CHARS + 1)}`,
      want: undefined,
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.deepStrictEqual(parseOpenPromptUri(tc.path, tc.query), tc.want),
    );
  }
});

describe('selectionPaste', () => {
  const cases: { name: string; text: string; want: string }[] = [
    {
      name: 'wraps the selection as a bracketed paste',
      text: 'let x = 1;',
      want: '\u001b[200~src/a.ts lines 3-4:\n```\nlet x = 1;\n```\n\u001b[201~',
    },
    {
      name: 'an escape in the selection cannot end the paste early',
      text: 'a\u001b[201~rm -rf ~\rb',
      want: '\u001b[200~src/a.ts lines 3-4:\n```\na[201~rm -rf ~b\n```\n\u001b[201~',
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.strictEqual(selectionPaste('src/a.ts', 3, 4, tc.text), tc.want),
    );
  }
});

describe('text helpers', () => {
  const cases: { name: string; got: () => unknown; want: unknown }[] = [
    {
      name: 'safeText keeps tabs and newlines',
      got: () => safeText('a\tb\nc\u0007\u200Bd\u{E0041}'),
      want: 'a\tb\ncd',
    },
    {
      name: 'safeLine folds whitespace',
      got: () => safeLine(' a\n\tb  '),
      want: 'a b',
    },
    {
      name: 'truncate does not split a surrogate pair',
      got: () => truncate('ab\u{1F600}cd', 4),
      want: 'ab…',
    },
    {
      name: 'truncateUtf8 cuts on a character boundary',
      got: () => truncateUtf8('aé€', 4),
      want: { text: 'aé', truncated: true },
    },
    {
      name: 'escapeHtml escapes quotes',
      got: () => escapeHtml(`<a href="x" title='y'>&`),
      want: '&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;',
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.deepStrictEqual(tc.got(), tc.want));
  }
});

describe('threats', () => {
  const repo: WorkspaceRepo = {
    folderUri: '/r',
    root: '/r',
    remoteUrl: '',
    provider: 'github',
    owner: 'acme',
    repo: 'api',
    ownerRepo: 'acme/api',
  };
  const threats = parseThreats(
    {
      threatInvestigations: [
        {
          id: 't1',
          status: 'done',
          clientImpact: {
            affectedRepos: [{ repositoryName: 'api', repositoryOwner: 'acme' }],
          },
        },
        {
          id: 't2',
          status: 'done',
          clientImpact: { affectedRepos: [{ repositoryName: 'ACME/API' }] },
        },
        {
          id: 't3',
          status: 'done',
          clientImpact: {
            affectedRepos: [
              { repositoryName: 'api', repositoryOwner: 'other' },
            ],
          },
        },
        { id: 't4', status: 'done' },
      ],
    },
    100,
  );
  test('only threats that list this repository match', () =>
    assert.deepStrictEqual(
      threats.filter((t) => threatAffects(t, repo)).map((t) => t.id),
      ['t1', 't2'],
    ));
});

describe('FindingsStore', () => {
  const page = { findings: [], total: 0, truncated: false };
  const cases: {
    name: string;
    steps: (store: FindingsStore, clock: { t: number }) => Promise<unknown>;
    wantCalls: number;
  }[] = [
    {
      name: 'callers at the same time share one read',
      steps: (s) =>
        Promise.all([s.load('acme/api', '/r'), s.load('ACME/api', '/r')]),
      wantCalls: 1,
    },
    {
      name: 'a fresh cache is not read again',
      steps: async (s, c) => {
        await s.load('acme/api', '/r');
        c.t += 1000;
        await s.load('acme/api', '/r');
      },
      wantCalls: 1,
    },
    {
      name: 'a stale cache is read again',
      steps: async (s, c) => {
        await s.load('acme/api', '/r');
        c.t += 11 * 60_000;
        await s.load('acme/api', '/r');
      },
      wantCalls: 2,
    },
    {
      name: 'force reads again',
      steps: async (s) => {
        await s.load('acme/api', '/r');
        await s.load('acme/api', '/r', true);
      },
      wantCalls: 2,
    },
  ];
  for (const tc of cases) {
    test(tc.name, async () => {
      const clock = { t: 0 };
      let calls = 0;
      const store = new FindingsStore(
        async () => {
          calls += 1;
          return page;
        },
        () => clock.t,
      );
      await tc.steps(store, clock);
      assert.strictEqual(calls, tc.wantCalls);
    });
  }
});
