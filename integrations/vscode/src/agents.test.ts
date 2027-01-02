import * as assert from 'assert';
import * as path from 'path';
import { describe, test } from 'node:test';

import {
  integrateArgs,
  listNames,
  presentAgents,
  readPlan,
  renderPlans,
  supportedTargets,
} from './agents';

const HELP =
  'Connects Nullify to a coding agent.\n\nUsage:\n  nullify integrate <claude-code|codex|cursor|vscode|devin|antigravity> [flags]\n';

describe('presentAgents', () => {
  const cases: {
    name: string;
    help: string;
    programs: string[];
    traces: string[];
    want: string[];
  }[] = [
    {
      name: 'found by program or by settings folder',
      help: HELP,
      programs: ['claude'],
      traces: ['.codex'],
      want: ['claude-code', 'codex'],
    },
    {
      name: 'the Antigravity program is agy',
      help: HELP,
      programs: ['agy'],
      traces: [],
      want: ['antigravity'],
    },
    {
      name: 'an agent that this CLI cannot set up is not offered',
      help: HELP,
      programs: ['gemini', 'kiro'],
      traces: ['.junie'],
      want: [],
    },
    {
      name: 'a CLI without integrate offers nothing',
      help: 'Error: unknown command "integrate"',
      programs: ['claude', 'codex'],
      traces: [],
      want: [],
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => {
      const got = presentAgents(
        {
          home: '/h',
          hasProgram: (p) => tc.programs.includes(p),
          exists: (f) =>
            tc.traces.some((t) => path.join('/h', t) === path.normalize(f)),
        },
        supportedTargets(tc.help),
      );
      assert.deepStrictEqual(
        got.map((a) => a.id),
        tc.want,
      );
    });
  }
});

describe('readPlan', () => {
  const agent = { id: 'codex', label: 'Codex' };
  const cases: { name: string; output: string; want: boolean }[] = [
    {
      name: 'a plan with changes',
      output: 'Create /r/AGENTS.md:\n    +x\n\nDry run: nothing changed.\n',
      want: true,
    },
    {
      name: 'already set up',
      output: 'Nullify is already set up for codex. Nothing to change.\n',
      want: false,
    },
    {
      name: 'a diff that quotes the dry run line',
      output: 'Create /r/x:\n    +Dry run: nothing changed.\n',
      want: false,
    },
  ];
  for (const tc of cases) {
    test(tc.name, () =>
      assert.strictEqual(readPlan(agent, tc.output).changes, tc.want),
    );
  }

  test('the document shows each plan and each refusal', () => {
    const text = renderPlans([
      readPlan(
        agent,
        'Create /r/AGENTS.md:\n    +x\n\nDry run: nothing changed.\n',
      ),
      {
        agent: { id: 'cursor', label: 'Cursor' },
        text: '',
        changes: false,
        error: 'the file is a link.',
      },
    ]);
    assert.match(
      text,
      /===== Codex =====\n\nCreate \/r\/AGENTS\.md:\n {4}\+x\n/,
    );
    assert.match(text, /Nullify cannot set up Cursor: the file is a link\./);
    assert.doesNotMatch(text, /Dry run/);
  });
});

test('integrate never runs without --dry-run or --yes', () => {
  assert.deepStrictEqual(
    [
      integrateArgs('codex', 'project', 'dry-run'),
      integrateArgs('codex', 'user', 'yes'),
    ],
    [
      ['integrate', '--scope=project', '--dry-run', '--', 'codex'],
      ['integrate', '--scope=user', '--yes', '--', 'codex'],
    ],
  );
});

test('listNames', () => {
  assert.deepStrictEqual(
    [[], ['A'], ['A', 'B'], ['A', 'B', 'C']].map(listNames),
    ['', 'A', 'A and B', 'A, B and C'],
  );
});
