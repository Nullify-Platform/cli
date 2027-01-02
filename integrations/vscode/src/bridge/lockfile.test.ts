import * as assert from 'assert';
import {
  mkdtemp,
  readdir,
  readFile,
  stat,
  symlink,
  writeFile,
  chmod,
  mkdir,
} from 'fs/promises';
import { renameSync, writeFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, test } from 'node:test';

import {
  ensureLockDir,
  lockPath,
  newToken,
  removeLock,
  sweepStaleLocks,
  writeLock,
  type LockContent,
} from './lockfile';

const POSIX = process.platform !== 'win32';

async function tmp(): Promise<string> {
  return mkdtemp(path.join(os.tmpdir(), 'nullify-ide-test-'));
}

function content(port: number, pid = process.pid): LockContent {
  return {
    protocolVersion: 1,
    pid,
    ideName: 'Visual Studio Code',
    ideVersion: '1.107.0',
    extensionVersion: '0.1.0',
    transport: 'ws',
    port,
    authToken: newToken(),
    workspaceFolders: ['/ws/app'],
  };
}

describe('lock file', () => {
  test('the token is 64 lowercase hex characters and new each time', () => {
    const a = newToken();
    assert.match(a, /^[0-9a-f]{64}$/);
    assert.notStrictEqual(a, newToken());
  });

  test(
    'the file is 0600 in a 0700 directory and holds the content',
    { skip: !POSIX },
    async () => {
      const dir = path.join(await tmp(), '.nullify', 'ide');
      const c = content(51234);
      const file = await writeLock(dir, c);
      assert.deepStrictEqual(
        {
          file,
          fileMode: (await stat(file)).mode & 0o777,
          dirMode: (await stat(dir)).mode & 0o777,
          parsed: JSON.parse(await readFile(file, 'utf8')),
          others: (await readdir(dir)).filter((n) => n !== '51234.lock'),
        },
        {
          file: lockPath(dir, 51234),
          fileMode: 0o600,
          dirMode: 0o700,
          parsed: c,
          others: [],
        },
      );
    },
  );

  test(
    'a directory with group or other access is tightened to 0700',
    { skip: !POSIX },
    async () => {
      const dir = path.join(await tmp(), 'ide');
      await mkdir(dir, { mode: 0o777 });
      await chmod(dir, 0o777);
      await ensureLockDir(dir);
      assert.strictEqual((await stat(dir)).mode & 0o777, 0o700);
    },
  );

  test('a directory that is a link is refused', { skip: !POSIX }, async () => {
    const root = await tmp();
    await mkdir(path.join(root, 'real'));
    await symlink(path.join(root, 'real'), path.join(root, 'ide'));
    await assert.rejects(
      ensureLockDir(path.join(root, 'ide')),
      /not a directory/,
    );
  });

  const sweepCases: {
    name: string;
    files: Record<string, string>;
    alive: number[];
    wantLeft: string[];
  }[] = [
    {
      name: 'removes the lock of a dead process and keeps live ones and other files',
      files: {
        '1111.lock': JSON.stringify(content(1111, 111)),
        '2222.lock': JSON.stringify(content(2222, 222)),
        'notes.txt': JSON.stringify({ pid: 111 }),
        '3333.lock': 'not json',
      },
      alive: [222],
      wantLeft: ['2222.lock', '3333.lock', 'notes.txt'],
    },
  ];
  for (const tc of sweepCases) {
    test(tc.name, async () => {
      const dir = await tmp();
      await Promise.all(
        Object.entries(tc.files).map(([n, c]) =>
          writeFile(path.join(dir, n), c),
        ),
      );
      await sweepStaleLocks(dir, (pid) => tc.alive.includes(pid));
      assert.deepStrictEqual((await readdir(dir)).sort(), tc.wantLeft);
    });
  }

  test('the sweep keeps a lock that another editor wrote after it was read', async () => {
    const dir = await tmp();
    await writeLock(dir, content(6666, 666));
    const fresh = content(6666, 777);
    await sweepStaleLocks(dir, (pid) => {
      writeFileSync(path.join(dir, 'next'), JSON.stringify(fresh));
      renameSync(path.join(dir, 'next'), lockPath(dir, 6666));
      return pid !== 666;
    });
    assert.deepStrictEqual(
      JSON.parse(await readFile(lockPath(dir, 6666), 'utf8')),
      fresh,
    );
  });

  test('removeLock removes only a lock this process wrote', async () => {
    const dir = await tmp();
    await writeLock(dir, content(4444));
    await writeFile(
      lockPath(dir, 5555),
      JSON.stringify(content(5555, process.pid + 1)),
    );
    await removeLock(dir, 4444);
    await removeLock(dir, 5555);
    assert.deepStrictEqual((await readdir(dir)).sort(), ['5555.lock']);
  });
});
