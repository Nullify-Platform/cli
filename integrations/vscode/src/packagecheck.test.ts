import * as assert from 'assert';
import { describe, test } from 'node:test';

import { parseManifest } from './manifests';
import { checkDependencies } from './packagecheck';

describe('checkDependencies names the packages past its limits', () => {
  const cases: { name: string; packages: number; want: string[] }[] = [
    { name: 'at the policy limit', packages: 50, want: [] },
    {
      name: 'past the policy limit',
      packages: 51,
      want: ['1 package was not checked against your package policy.'],
    },
    {
      name: 'past both limits',
      packages: 203,
      want: [
        '3 packages were not checked for malware and known vulnerabilities.',
        '153 packages were not checked against your package policy.',
      ],
    },
  ];
  for (const tc of cases) {
    test(tc.name, async () => {
      const text = Array.from(
        { length: tc.packages },
        (_, i) => `package-${i}==1.0.0`,
      ).join('\n');
      const answers = new Map<string, unknown>([
        ['api', { results: [] }],
        ['packages', { schemaVersion: 1, packages: [] }],
      ]);
      const got = await checkDependencies(
        { json: (args) => Promise.resolve(answers.get(args[0] ?? '')) },
        parseManifest('requirements', text),
        '/',
        new AbortController().signal,
      );
      assert.deepStrictEqual(got.problems, tc.want);
    });
  }
});
