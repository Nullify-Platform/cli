import * as assert from 'assert';
import { describe, test } from 'node:test';

import { Cli, CliError } from './cli';
import {
  reviewArgs,
  runReview,
  type ReviewIssue,
  type ReviewOutcome,
} from './review';
import {
  afterEdit,
  reviewView,
  type ReviewState,
  type ReviewTone,
} from './reviewstate';

const ISSUE: ReviewIssue = {
  path: 'a.ts',
  startLine: 1,
  endLine: 1,
  level: 0,
  message: 'm',
};

function done(outcome: Partial<ReviewOutcome>): ReviewState {
  return {
    kind: 'done',
    scope: 'changes',
    edited: false,
    outcome: {
      finished: true,
      summary: '',
      notChecked: '',
      issues: [],
      ...outcome,
    },
  };
}

describe('reviewView', () => {
  const cases: {
    name: string;
    state: ReviewState;
    text: RegExp;
    tone: ReviewTone;
    message: RegExp;
  }[] = [
    {
      name: 'running',
      state: { kind: 'running', scope: 'staged' },
      text: /spin/,
      tone: 'quiet',
      message: /^$/,
    },
    {
      name: 'clean',
      state: done({}),
      text: /clean$/,
      tone: 'quiet',
      message: /no security issues found in your changes\.$/,
    },
    {
      name: 'clean, but a part was not checked',
      state: done({ notChecked: 'big.sql' }),
      text: /partly checked$/,
      tone: 'quiet',
      message: /Some parts were not checked\.$/,
    },
    {
      name: 'one issue',
      state: done({ issues: [ISSUE] }),
      text: /1 issue$/,
      tone: 'warning',
      message: /1 issue in your changes\.$/,
    },
    {
      name: 'not finished never reads as clean',
      state: done({ finished: false }),
      text: /not finished$/,
      tone: 'warning',
      message: /did not finish\. It cannot say that your change is safe\.$/,
    },
    {
      name: 'failed',
      state: { kind: 'failed', scope: 'changes', reason: 'No network.' },
      text: /failed$/,
      tone: 'error',
      message: /the review failed\. No network\.$/,
    },
    {
      name: 'a file was saved after a clean review',
      state: afterEdit(done({})),
      text: /files changed$/,
      tone: 'quiet',
      message: /^$/,
    },
  ];
  for (const tc of cases) {
    test(tc.name, () => {
      const view = reviewView(tc.state);
      assert.ok(view);
      assert.match(view.text, tc.text);
      assert.strictEqual(view.tone, tc.tone);
      assert.match(view.message, tc.message);
    });
  }

  test('no review shows nothing', () => {
    assert.strictEqual(reviewView(afterEdit({ kind: 'none' })), undefined);
  });
});

test('the staged review reads only the staged change', () => {
  assert.deepStrictEqual(
    [reviewArgs('changes'), reviewArgs('staged')],
    [
      ['review', '-o', 'json'],
      ['review', '--staged', '--base', 'HEAD', '-o', 'json'],
    ],
  );
});

// The review runs a real child process that prints and exits as the CLI does.
describe('runReview', () => {
  const partial = JSON.stringify({
    version: 1,
    finished: false,
    summary: '',
    notChecked: '',
    findings: [
      {
        file: 'a.ts',
        line: 3,
        endLine: 3,
        severity: 'HIGH',
        confidence: 'HIGH',
        title: 'SQL injection',
        explanation: '',
        exploit: '',
      },
    ],
    localSecrets: [],
  });
  const finished = JSON.stringify({ finished: true, findings: [] });
  const run = (stdout: string, exit: number): Promise<ReviewState> =>
    runReview(
      {
        json: (_args, opts) =>
          new Cli(() => process.execPath).json(
            [
              '-e',
              'process.stdout.write(process.argv[1]);process.stderr.write("Error: no answer");process.exitCode=Number(process.argv[2])',
              '--',
              stdout,
              String(exit),
            ],
            opts,
          ),
      },
      'changes',
      {},
    ).then((outcome) => done(outcome));

  const shown: { name: string; stdout: string; exit: number; text: RegExp }[] =
    [
      {
        name: 'exit 3 with partial JSON shows the findings as not finished',
        stdout: partial,
        exit: 3,
        text: /not finished, 1 issue$/,
      },
      {
        name: 'exit 1 is a finished review that blocks',
        stdout: finished,
        exit: 1,
        text: /clean$/,
      },
    ];
  for (const tc of shown) {
    test(tc.name, async () =>
      assert.match(
        reviewView(await run(tc.stdout, tc.exit))?.text ?? '',
        tc.text,
      ),
    );
  }

  const failed: { name: string; stdout: string; exit: number }[] = [
    { name: 'exit 3 with no output is a failure', stdout: '', exit: 3 },
    { name: 'exit 3 with cut JSON is a failure', stdout: '{"fin', exit: 3 },
    {
      name: 'exit 3 after a finished result is a failure',
      stdout: finished,
      exit: 3,
    },
    { name: 'partial JSON with exit 2 is a failure', stdout: partial, exit: 2 },
  ];
  for (const tc of failed) {
    test(tc.name, () =>
      assert.rejects(run(tc.stdout, tc.exit), (err) => {
        assert.ok(err instanceof CliError);
        assert.strictEqual(err.exitCode, tc.exit);
        return true;
      }),
    );
  }
});
