import * as assert from 'assert';
import { mkdtemp, readFile, stat, writeFile } from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { test } from 'node:test';

import { Registry, type PendingJump } from './registry';

const DAY_MS = 24 * 60 * 60 * 1000;

// fakeClock returns a manually-advanced clock so lastSeen ordering and TTL
// expiry are deterministic (Date.now can tie within one millisecond).
function fakeClock(start = 1_000_000) {
  let now = start;
  return {
    now: () => now,
    advance: (ms: number) => {
      now += ms;
    },
  };
}

async function tmpRegistry(): Promise<{
  registry: Registry;
  dir: string;
  clock: ReturnType<typeof fakeClock>;
}> {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'nullify-registry-'));
  const clock = fakeClock();
  return { registry: new Registry(dir, clock.now), dir, clock };
}

function jump(root: string, expiresAt: number): PendingJump {
  return { root, path: 'src/db.go', startLine: 42, expiresAt };
}

test('record/lookup roundtrip', async () => {
  const { registry } = await tmpRegistry();
  await registry.recordRepo('acme/api', '/ws/api');
  const roots = await registry.lookupRepo('acme/api');
  assert.strictEqual(roots.length, 1);
  assert.strictEqual(roots[0]?.root, '/ws/api');
});

test('roots are ordered by lastSeen desc and re-record refreshes', async () => {
  const { registry, clock } = await tmpRegistry();
  await registry.recordRepo('acme/api', '/ws/old');
  clock.advance(10);
  await registry.recordRepo('acme/api', '/ws/new');
  assert.deepStrictEqual(
    (await registry.lookupRepo('acme/api')).map((r) => r.root),
    ['/ws/new', '/ws/old'],
  );

  clock.advance(10);
  await registry.recordRepo('acme/api', '/ws/old');
  assert.deepStrictEqual(
    (await registry.lookupRepo('acme/api')).map((r) => r.root),
    ['/ws/old', '/ws/new'],
  );
});

test('roots per repo are capped at the most recent five', async () => {
  const { registry, clock } = await tmpRegistry();
  for (let i = 1; i <= 7; i++) {
    clock.advance(1);
    await registry.recordRepo('acme/api', `/ws/r${i}`);
  }
  assert.deepStrictEqual(
    (await registry.lookupRepo('acme/api')).map((r) => r.root),
    ['/ws/r7', '/ws/r6', '/ws/r5', '/ws/r4', '/ws/r3'],
  );
});

test('roots older than the TTL are pruned from lookup', async () => {
  const { registry, clock } = await tmpRegistry();
  await registry.recordRepo('acme/api', '/ws/stale');
  clock.advance(31 * DAY_MS);
  await registry.recordRepo('acme/api', '/ws/fresh');
  assert.deepStrictEqual(
    (await registry.lookupRepo('acme/api')).map((r) => r.root),
    ['/ws/fresh'],
  );
});

test('corrupt file reads as empty and recovers on next write', async () => {
  const { registry, dir } = await tmpRegistry();
  const file = path.join(dir, 'ide-workspaces.json');
  await writeFile(file, 'not json at all', 'utf8');
  assert.deepStrictEqual(await registry.lookupRepo('acme/api'), []);

  await writeFile(file, JSON.stringify({ version: 99, repos: 'nope' }), 'utf8');
  assert.deepStrictEqual(await registry.lookupRepo('acme/api'), []);

  await registry.recordRepo('acme/api', '/ws/api');
  assert.strictEqual((await registry.lookupRepo('acme/api')).length, 1);
  const raw = JSON.parse(await readFile(file, 'utf8')) as { version: number };
  assert.strictEqual(raw.version, 1);
});

test('pending jump is consumed exactly once', async () => {
  const { registry, clock } = await tmpRegistry();
  await registry.setPendingJump(jump('/ws/api', clock.now() + 60_000));
  const taken = await registry.takePendingJump('/ws/api');
  assert.ok(taken);
  assert.strictEqual(taken.path, 'src/db.go');
  assert.strictEqual(taken.startLine, 42);
  assert.strictEqual(await registry.takePendingJump('/ws/api'), undefined);
});

test('expired pending jump is not returned but is cleared', async () => {
  const { registry, clock } = await tmpRegistry();
  await registry.setPendingJump(jump('/ws/api', clock.now() + 10));
  clock.advance(20);
  assert.strictEqual(await registry.takePendingJump('/ws/api'), undefined);
  assert.strictEqual(await registry.takePendingJump('/ws/api'), undefined);
});

test('jump for a different root is not consumed', async () => {
  const { registry, clock } = await tmpRegistry();
  await registry.setPendingJump(jump('/ws/api', clock.now() + 60_000));
  assert.strictEqual(await registry.takePendingJump('/ws/other'), undefined);
  const taken = await registry.takePendingJump('/ws/api');
  assert.ok(taken);
  assert.strictEqual(taken.root, '/ws/api');
});

test('jump root matching tolerates unnormalized path variants', async () => {
  const { registry, clock } = await tmpRegistry();
  await registry.setPendingJump(jump('/ws/api/', clock.now() + 60_000));
  const taken = await registry.takePendingJump('/ws/./api');
  assert.ok(taken);
  assert.strictEqual(await registry.takePendingJump('/ws/api'), undefined);
});

test(
  'the registry folder and file are private to the user',
  { skip: process.platform === 'win32' },
  async () => {
    const base = await mkdtemp(path.join(os.tmpdir(), 'nullify-registry-'));
    const dir = path.join(base, '.nullify');
    await new Registry(dir, fakeClock().now).recordRepo('acme/api', '/r');
    assert.deepStrictEqual(
      [
        (await stat(dir)).mode & 0o777,
        (await stat(path.join(dir, 'ide-workspaces.json'))).mode & 0o777,
      ],
      [0o700, 0o600],
    );
  },
);
