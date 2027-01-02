import * as assert from 'assert';
import { describe, test } from 'node:test';

import {
  packageActions,
  parseRequest,
  reasonProblem,
  requestArgs,
  whyBlocked,
  type ExceptionRequest,
  type PackageAction,
} from './exceptions';
import { parseManifest } from './manifests';
import { verdicts, withPolicyDenials, type PackageVerdict } from './packages';

const DEPS = parseManifest(
  'package.json',
  '{\n"dependencies": {\n"left-pad": "1.3.0"\n}\n}',
);

// refused is the verdict for one policy row of `nullify packages check`.
function refused(row: Record<string, unknown>): PackageVerdict {
  const [v] = withPolicyDenials(verdicts(DEPS, {}), {
    schemaVersion: 1,
    packages: [
      {
        ecosystem: 'npm',
        name: 'left-pad',
        version: '1.3.0',
        verdict: 'deny',
        source: 'policy',
        ...row,
      },
    ],
  });
  assert.ok(v);
  return v;
}

describe('a refused package', () => {
  const cases: {
    name: string;
    row: Record<string, unknown>;
    message: RegExp;
    actions: PackageAction[];
    why: RegExp;
  }[] = [
    {
      name: 'gives the reason and offers a request',
      row: { reasons: ['Published 2 days ago', ''], requestable: true },
      message: /blocks left-pad.*\. Published 2 days ago\.$/,
      actions: ['request', 'why'],
      why: /^Published 2 days ago\.\n\nIf you need this package/,
    },
    {
      name: 'a CLI that does not say if it takes requests',
      row: {},
      message: /blocks left-pad[^.]*1\.3\.0[^.]*\.$/,
      actions: ['request', 'why'],
      why: /did not give a reason/,
    },
    {
      name: 'the organisation takes no requests',
      row: { reasons: ['Known malware.'], requestable: false },
      message: /Known malware\.$/,
      actions: ['why'],
      why: /does not take exception requests/,
    },
    {
      name: 'a request is open',
      row: { requestable: true, exceptionUrl: 'https://app.example.com/r/1' },
      message: /blocks left-pad/,
      actions: ['open', 'why'],
      why: /An exception request for it is open/,
    },
    {
      name: 'an unsafe request address is not offered',
      row: { requestable: true, exceptionUrl: 'command:evil' },
      message: /blocks left-pad/,
      actions: ['request', 'why'],
      why: /request an exception/,
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => {
      const v = refused(tc.row);
      assert.strictEqual(v.policy?.spec, 'npm:left-pad@1.3.0');
      assert.match(v.message, tc.message);
      assert.deepStrictEqual(packageActions(v), tc.actions);
      assert.match(whyBlocked(v), tc.why);
    });
  }
});

describe('reasonProblem', () => {
  const cases: { name: string; reason: string; want: RegExp }[] = [
    { name: 'long enough', reason: 'Needed for the build', want: /^$/ },
    { name: 'only spaces', reason: '          ', want: /at least 8/ },
    { name: 'too long', reason: 'x'.repeat(513), want: /at most 512/ },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.match(reasonProblem(tc.reason) ?? '', tc.want));
  }
});

test('the reason is one bound line and the package follows --', () => {
  assert.deepStrictEqual(
    requestArgs('npm:left-pad@1.3.0', '--days 9\nneeded now'),
    [
      'packages',
      'request',
      '--reason=--days 9 needed now',
      '--json',
      '--',
      'npm:left-pad@1.3.0',
    ],
  );
});

describe('parseRequest', () => {
  const cases: {
    name: string;
    data: unknown;
    want: ExceptionRequest | undefined;
  }[] = [
    {
      name: 'a pending request',
      data: {
        request: {
          id: 'r1',
          state: 'pending',
          url: 'https://app.example.com/r',
        },
      },
      want: { approved: false, url: 'https://app.example.com/r' },
    },
    {
      name: 'approved, with no safe address',
      data: { request: { id: 'r1', state: 'approved', url: 'http://x' } },
      want: { approved: true, url: '' },
    },
    { name: 'no confirmation', data: null, want: undefined },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.deepStrictEqual(parseRequest(tc.data), tc.want));
  }
});
