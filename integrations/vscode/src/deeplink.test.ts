import * as assert from 'assert';
import * as path from 'path';
import { test } from 'node:test';

import {
  isSafeRelativePath,
  parseOpenFindingUri,
  resolveFilePath,
  resolveTarget,
} from './deeplink';

// --- parseOpenFindingUri --------------------------------------------------

function query(params: Record<string, string>): string {
  return new URLSearchParams(params).toString();
}

const FULL = {
  owner: 'acme',
  repo: 'api',
  path: 'src/db.go',
  startLine: '42',
  endLine: '44',
  startColumn: '1',
  endColumn: '10',
  findingId: 'abc',
};

test('parse: full parameter set', () => {
  assert.deepStrictEqual(parseOpenFindingUri('/openFinding', query(FULL)), {
    owner: 'acme',
    repo: 'api',
    path: 'src/db.go',
    startLine: 42,
    endLine: 44,
    startColumn: 1,
    endColumn: 10,
    findingId: 'abc',
  });
});

test('parse: minimal owner/repo/path', () => {
  const req = parseOpenFindingUri(
    '/openFinding',
    query({ owner: 'acme', repo: 'api', path: 'src/db.go' }),
  );
  assert.ok(req);
  assert.strictEqual(req.owner, 'acme');
  assert.strictEqual(req.startLine, undefined);
  assert.strictEqual(req.findingId, undefined);
});

test('parse: wrong or differently-cased uri path rejected', () => {
  const q = query(FULL);
  assert.strictEqual(parseOpenFindingUri('/openfinding', q), undefined);
  assert.strictEqual(parseOpenFindingUri('/OpenFinding', q), undefined);
  assert.strictEqual(parseOpenFindingUri('/other', q), undefined);
  assert.strictEqual(parseOpenFindingUri('', q), undefined);
  assert.strictEqual(parseOpenFindingUri('/openFinding/extra', q), undefined);
});

test('parse: missing required params rejected', () => {
  for (const missing of ['owner', 'repo', 'path'] as const) {
    const params = { owner: 'acme', repo: 'api', path: 'src/db.go' };
    delete (params as Record<string, string>)[missing];
    assert.strictEqual(
      parseOpenFindingUri('/openFinding', query(params)),
      undefined,
      `expected rejection without ${missing}`,
    );
  }
  assert.strictEqual(
    parseOpenFindingUri(
      '/openFinding',
      query({ owner: '', repo: 'api', path: 'src/db.go' }),
    ),
    undefined,
  );
});

test('parse: non-numeric, negative, zero, and float lines rejected', () => {
  for (const bad of ['abc', '-1', '0', '1.5', '1e3', ' 2', '']) {
    assert.strictEqual(
      parseOpenFindingUri('/openFinding', query({ ...FULL, startLine: bad })),
      undefined,
      `expected rejection for startLine=${JSON.stringify(bad)}`,
    );
  }
});

test('parse: overlong digit string for a line param rejected', () => {
  // Number('9'.repeat(400)) overflows to Infinity; the safe-integer refine
  // must reject it rather than let a nonsense line number through.
  assert.strictEqual(
    parseOpenFindingUri(
      '/openFinding',
      query({ ...FULL, startLine: '9'.repeat(400) }),
    ),
    undefined,
  );
});

test('parse: owner/repo with path separators rejected', () => {
  assert.strictEqual(
    parseOpenFindingUri(
      '/openFinding',
      query({ owner: 'a/b', repo: 'api', path: 'x.go' }),
    ),
    undefined,
  );
  assert.strictEqual(
    parseOpenFindingUri(
      '/openFinding',
      query({ owner: 'acme', repo: 'a\\b', path: 'x.go' }),
    ),
    undefined,
  );
});

// --- path security --------------------------------------------------------

test('isSafeRelativePath: traversal segments rejected on both separators', () => {
  for (const bad of [
    '../x',
    'a/../../b',
    'a/..\\..\\b',
    '..\\x',
    'a\\..\\b',
    '..',
  ]) {
    assert.strictEqual(
      isSafeRelativePath(bad),
      false,
      `expected reject ${bad}`,
    );
  }
});

test('isSafeRelativePath: absolute paths rejected', () => {
  for (const bad of [
    '/etc/passwd',
    'C:\\windows\\system32',
    'c:/x',
    'C:x',
    '\\x',
    '\\\\server\\share',
  ]) {
    assert.strictEqual(
      isSafeRelativePath(bad),
      false,
      `expected reject ${bad}`,
    );
  }
});

test('isSafeRelativePath: empty and dot-only rejected', () => {
  assert.strictEqual(isSafeRelativePath(''), false);
  assert.strictEqual(isSafeRelativePath('.'), false);
  assert.strictEqual(isSafeRelativePath('./.'), false);
});

test('isSafeRelativePath: plain relative paths accepted', () => {
  assert.strictEqual(isSafeRelativePath('src/db.go'), true);
  assert.strictEqual(isSafeRelativePath('a/./b'), true);
  assert.strictEqual(isSafeRelativePath('README.md'), true);
});

test('resolveFilePath: contained path is joined onto root', () => {
  const root = path.join('/', 'ws', 'app');
  assert.strictEqual(
    resolveFilePath(root, 'src/db.go'),
    path.join(root, 'src', 'db.go'),
  );
});

test('resolveFilePath: escapes return undefined', () => {
  const root = path.join('/', 'ws', 'app');
  for (const bad of ['../secrets', 'a/../../b', '/etc/passwd', '..', '.']) {
    assert.strictEqual(
      resolveFilePath(root, bad),
      undefined,
      `expected undefined for ${bad}`,
    );
  }
});

// --- resolveTarget --------------------------------------------------------

const REQ = { owner: 'ACME', repo: 'Api', path: 'x.go' };

test('resolveTarget: case-insensitive ownerRepo match', () => {
  const repos = [{ ownerRepo: 'other/repo' }, { ownerRepo: 'acme/api' }];
  assert.strictEqual(resolveTarget(repos, REQ), repos[1]);
});

test('resolveTarget: miss and empty ownerRepo entries return undefined', () => {
  assert.strictEqual(
    resolveTarget([{ ownerRepo: '' }, { ownerRepo: 'acme/web' }], REQ),
    undefined,
  );
  assert.strictEqual(resolveTarget([], REQ), undefined);
});
