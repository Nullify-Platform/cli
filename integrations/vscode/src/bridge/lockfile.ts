import { randomBytes } from 'crypto';
import { constants } from 'fs';
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  rename,
  unlink,
} from 'fs/promises';
import * as os from 'os';
import * as path from 'path';

// Lock files of the IDE bridge (ide-protocol.md section 1). The extension
// writes ~/.nullify/ide/<port>.lock with mode 0600 in a 0700 directory, by a
// temporary file and a rename, and removes it when the bridge stops. It also
// removes lock files of processes that are no longer alive.

export const PROTOCOL_VERSION = 1;
const MAX_LOCK_BYTES = 64 * 1024;
const LOCK_NAME = /^(\d{1,5})\.lock$/;

export interface LockContent {
  readonly protocolVersion: number;
  readonly pid: number;
  readonly ideName: string;
  readonly ideVersion: string;
  readonly extensionVersion: string;
  readonly transport: 'ws';
  readonly port: number;
  readonly authToken: string;
  readonly workspaceFolders: readonly string[];
}

export function defaultLockDir(): string {
  return path.join(os.homedir(), '.nullify', 'ide');
}

// newToken returns 32 random bytes as 64 lowercase hex characters.
export function newToken(): string {
  return randomBytes(32).toString('hex');
}

const POSIX = process.platform !== 'win32';

// ensureLockDir creates dir (and its parent) with mode 0700 and checks that
// it is a real directory, not a link, owned by this user, with no group or
// other access. It tightens the mode of a directory this user owns.
export async function ensureLockDir(dir: string): Promise<void> {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const st = await lstat(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new Error(`${dir} is not a directory`);
  }
  if (!POSIX) {
    return;
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`${dir} is owned by another user`);
  }
  if ((st.mode & 0o077) !== 0) {
    await chmod(dir, 0o700);
  }
}

export function lockPath(dir: string, port: number): string {
  return path.join(dir, `${port}.lock`);
}

// writeLock writes the lock file atomically with mode 0600. The temporary
// file is created exclusively, so an existing file or link at that name is
// never followed.
export async function writeLock(
  dir: string,
  content: LockContent,
): Promise<string> {
  await ensureLockDir(dir);
  const data = JSON.stringify(content);
  if (Buffer.byteLength(data, 'utf8') > MAX_LOCK_BYTES) {
    throw new Error('lock file content is too large');
  }
  const target = lockPath(dir, content.port);
  const tmp = path.join(
    dir,
    `.${content.port}.lock.${process.pid}.${randomBytes(6).toString('hex')}`,
  );
  const fh = await open(
    tmp,
    constants.O_WRONLY |
      constants.O_CREAT |
      constants.O_EXCL |
      (POSIX ? constants.O_NOFOLLOW : 0),
    0o600,
  );
  try {
    await fh.writeFile(data, 'utf8');
    await fh.sync();
  } finally {
    await fh.close();
  }
  try {
    await rename(tmp, target);
  } catch (err) {
    await unlink(tmp).catch(() => undefined);
    throw err;
  }
  return target;
}

// removeLock deletes the lock file of port when it names this process.
export async function removeLock(
  dir: string,
  port: number,
  pid: number = process.pid,
): Promise<void> {
  const file = lockPath(dir, port);
  const content = await readLock(file);
  if (content?.pid === pid) {
    await unlinkSame(file, content.ino);
  }
}

// unlinkSame deletes file only if it is still the file that was read. A
// lock file is replaced by rename, which gives it a new inode, so a lock
// that another editor wrote in the meantime is kept.
async function unlinkSame(file: string, ino: number): Promise<boolean> {
  try {
    if ((await lstat(file)).ino !== ino) {
      return false;
    }
    await unlink(file);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

export type IsAlive = (pid: number) => boolean;

export function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

// sweepStaleLocks deletes lock files in dir whose pid is not alive. It skips
// any entry that is not a regular file with a lock file name.
export async function sweepStaleLocks(
  dir: string,
  isAlive: IsAlive = processAlive,
): Promise<string[]> {
  let names: string[];
  try {
    names = await readdir(dir);
  } catch {
    return [];
  }
  const removed: string[] = [];
  for (const name of names) {
    if (!LOCK_NAME.test(name)) {
      continue;
    }
    const file = path.join(dir, name);
    const content = await readLock(file);
    if (
      content &&
      !isAlive(content.pid) &&
      (await unlinkSame(file, content.ino))
    ) {
      removed.push(name);
    }
  }
  return removed;
}

async function readLock(
  file: string,
): Promise<{ pid: number; ino: number } | undefined> {
  try {
    const st = await lstat(file);
    if (!st.isFile() || st.size > MAX_LOCK_BYTES) {
      return undefined;
    }
    const fh = await open(
      file,
      constants.O_RDONLY | (POSIX ? constants.O_NOFOLLOW : 0),
    );
    try {
      const parsed = JSON.parse(await fh.readFile('utf8')) as unknown;
      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        Number.isSafeInteger((parsed as { pid?: unknown }).pid)
      ) {
        return { pid: (parsed as { pid: number }).pid, ino: st.ino };
      }
      return undefined;
    } finally {
      await fh.close();
    }
  } catch {
    return undefined;
  }
}
