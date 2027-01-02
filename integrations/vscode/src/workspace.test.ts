import * as assert from 'assert';
import * as path from 'path';
import { test } from 'node:test';

import {
  parseRemote,
  ownerRepo,
  WorkspaceMap,
  type UriLike,
  type WorkspaceFolderLike,
} from './workspace';

// --- parseRemote ---------------------------------------------------------

test('parseRemote: https with .git', () => {
  assert.deepStrictEqual(parseRemote('https://github.com/acme/widget.git'), {
    provider: 'github',
    host: 'github.com',
    owner: 'acme',
    repo: 'widget',
  });
});

test('parseRemote: https without .git, trailing slash', () => {
  assert.deepStrictEqual(parseRemote('https://gitlab.com/acme/widget/'), {
    provider: 'gitlab',
    host: 'gitlab.com',
    owner: 'acme',
    repo: 'widget',
  });
});

test('parseRemote: scp-style ssh', () => {
  assert.deepStrictEqual(parseRemote('git@bitbucket.org:acme/widget.git'), {
    provider: 'bitbucket',
    host: 'bitbucket.org',
    owner: 'acme',
    repo: 'widget',
  });
});

test('parseRemote: ssh:// url', () => {
  assert.deepStrictEqual(
    parseRemote('ssh://git@github.com:22/acme/widget.git'),
    { provider: 'github', host: 'github.com', owner: 'acme', repo: 'widget' },
  );
});

test('parseRemote: self-hosted host is unknown provider', () => {
  assert.deepStrictEqual(parseRemote('https://git.internal.corp/acme/widget'), {
    provider: 'unknown',
    host: 'git.internal.corp',
    owner: 'acme',
    repo: 'widget',
  });
});

test('parseRemote: provider name as host substring stays unknown', () => {
  // A self-hosted host merely containing a provider name must not be
  // misclassified as the SaaS provider.
  assert.strictEqual(
    parseRemote('https://githubcorp.example.com/acme/widget.git')?.provider,
    'unknown',
  );
  assert.strictEqual(
    parseRemote('git@my-gitlab-mirror.internal:acme/widget.git')?.provider,
    'unknown',
  );
});

test('parseRemote: provider subdomain is matched', () => {
  assert.strictEqual(
    parseRemote('https://git.github.com/acme/widget.git')?.provider,
    'github',
  );
});

test('parseRemote: subgroup path keeps last two segments', () => {
  const r = parseRemote('https://gitlab.com/group/sub/widget.git');
  assert.strictEqual(r?.owner, 'sub');
  assert.strictEqual(r?.repo, 'widget');
});

test('parseRemote: garbage returns undefined', () => {
  assert.strictEqual(parseRemote('not a url'), undefined);
  assert.strictEqual(parseRemote(''), undefined);
});

test('parseRemote: host-root repo with no owner returns undefined', () => {
  // The host must never be captured as the owner.
  assert.strictEqual(parseRemote('https://github.com/widget.git'), undefined);
});

test('ownerRepo formats owner/repo', () => {
  assert.strictEqual(
    ownerRepo({
      provider: 'github',
      host: 'github.com',
      owner: 'acme',
      repo: 'widget',
    }),
    'acme/widget',
  );
});

// --- WorkspaceMap --------------------------------------------------------

function uri(fsPath: string): UriLike {
  return { fsPath, toString: () => `file://${fsPath}` };
}

function folder(fsPath: string): WorkspaceFolderLike {
  return { uri: uri(fsPath) };
}

// fakeGit answers rev-parse toplevel + remote url from a dir→config table.
function fakeGit(table: Record<string, { root?: string; remote?: string }>) {
  const calls: string[][] = [];
  const run = async (args: string[], cwd: string): Promise<string> => {
    calls.push([cwd, ...args]);
    const cfg = table[cwd];
    if (!cfg) {
      throw new Error('not a git repo');
    }
    if (args.includes('--show-toplevel')) {
      if (!cfg.root) {
        throw new Error('not a git repo');
      }
      return cfg.root;
    }
    if (args.includes('remote.origin.url')) {
      return cfg.remote ?? '';
    }
    return '';
  };
  return { run, calls };
}

test('init resolves a single repo folder', async () => {
  const root = path.join('/', 'ws', 'app');
  const git = fakeGit({
    [root]: { root, remote: 'https://github.com/acme/app.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(root)]);
  await map.init();

  const repo = map.resolve(uri(path.join(root, 'src', 'main.ts')));
  assert.ok(repo);
  assert.strictEqual(repo.ownerRepo, 'acme/app');
  assert.strictEqual(repo.provider, 'github');
  assert.strictEqual(repo.root, root);
});

test('multi-root maps each folder to its own repo', async () => {
  const a = path.join('/', 'ws', 'a');
  const b = path.join('/', 'ws', 'b');
  const git = fakeGit({
    [a]: { root: a, remote: 'git@github.com:acme/a.git' },
    [b]: { root: b, remote: 'https://gitlab.com/acme/b.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(a), folder(b)]);
  await map.init();

  assert.strictEqual(
    map.resolve(uri(path.join(a, 'x.go')))?.ownerRepo,
    'acme/a',
  );
  assert.strictEqual(
    map.resolve(uri(path.join(b, 'y.go')))?.ownerRepo,
    'acme/b',
  );
  assert.strictEqual(
    map.resolve(uri(path.join(a, 'x.go')))?.provider,
    'github',
  );
  assert.strictEqual(
    map.resolve(uri(path.join(b, 'y.go')))?.provider,
    'gitlab',
  );
});

test('file in subdir maps to repo root and relativePath is repo-relative', async () => {
  const root = path.join('/', 'ws', 'app');
  const git = fakeGit({
    [root]: { root, remote: 'https://github.com/acme/app.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(root)]);
  await map.init();

  const file = uri(path.join(root, 'pkg', 'deep', 'f.ts'));
  const repo = map.resolve(file);
  assert.ok(repo);
  assert.strictEqual(repo.root, root);
  assert.strictEqual(
    map.relativePath(file, repo),
    path.join('pkg', 'deep', 'f.ts'),
  );
});

test('folder opened at a repo subdir: --path label is git-root-relative', async () => {
  // The monorepo case: VS Code opens a subdirectory (services/sast) while the
  // git root is above it. The scan-file --path must be relative to the git root
  // (services/sast/...), not the opened folder, so the secrets fingerprint
  // matches the platform's repo-root-keyed FilePath and correlation succeeds.
  const gitRoot = path.join('/', 'mono');
  const opened = path.join(gitRoot, 'services', 'sast');
  const git = fakeGit({
    [opened]: { root: gitRoot, remote: 'https://github.com/acme/mono.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(opened)]);
  await map.init();

  const file = uri(path.join(opened, 'src', 'main.go'));
  const repo = map.resolve(file);
  assert.ok(repo);
  assert.strictEqual(repo.root, gitRoot);
  assert.strictEqual(
    map.relativePath(file, repo),
    path.join('services', 'sast', 'src', 'main.go'),
  );
});

test('no remote yields empty ownerRepo, unknown provider, still resolves root', async () => {
  const root = path.join('/', 'ws', 'app');
  const git = fakeGit({ [root]: { root, remote: '' } });
  const map = new WorkspaceMap(git.run, () => [folder(root)]);
  await map.init();

  const repo = map.resolve(uri(path.join(root, 'a.txt')));
  assert.ok(repo);
  assert.strictEqual(repo.ownerRepo, '');
  assert.strictEqual(repo.provider, 'unknown');
  assert.strictEqual(repo.root, root);
});

test('resolve returns undefined for a uri outside any folder', async () => {
  const root = path.join('/', 'ws', 'app');
  const git = fakeGit({
    [root]: { root, remote: 'https://github.com/acme/app.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(root)]);
  await map.init();

  assert.strictEqual(
    map.resolve(uri(path.join('/', 'elsewhere', 'z.ts'))),
    undefined,
  );
});

test('applyFolderChange adds and removes entries', async () => {
  const a = path.join('/', 'ws', 'a');
  const b = path.join('/', 'ws', 'b');
  const git = fakeGit({
    [a]: { root: a, remote: 'https://github.com/acme/a.git' },
    [b]: { root: b, remote: 'https://github.com/acme/b.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(a)]);
  await map.init();
  assert.ok(map.resolve(uri(path.join(a, 'x'))));
  assert.strictEqual(map.resolve(uri(path.join(b, 'y'))), undefined);

  await map.applyFolderChange([folder(b)], []);
  assert.ok(map.resolve(uri(path.join(b, 'y'))));

  await map.applyFolderChange([], [folder(a)]);
  assert.strictEqual(map.resolve(uri(path.join(a, 'x'))), undefined);
  assert.ok(map.resolve(uri(path.join(b, 'y'))));
});

test('shared git root: closest folder wins deterministically', async () => {
  // Two opened folders are subdirectories of one monorepo, so git resolves the
  // same toplevel (and the same single remote) for both. A file under either
  // folder must resolve to that folder's own entry, not to iteration order.
  const rootRepo = path.join('/', 'mono');
  const subA = path.join(rootRepo, 'a');
  const subB = path.join(rootRepo, 'b');
  const git = fakeGit({
    [subA]: { root: rootRepo },
    [subB]: { root: rootRepo },
    [rootRepo]: { root: rootRepo, remote: 'https://github.com/acme/mono.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(subA), folder(subB)]);
  await map.init();

  const fromB = map.resolve(uri(path.join(subB, 'deep', 'f.ts')));
  assert.strictEqual(fromB?.folderUri, subB);
  assert.strictEqual(fromB?.ownerRepo, 'acme/mono');
  const fromA = map.resolve(uri(path.join(subA, 'g.ts')));
  assert.strictEqual(fromA?.folderUri, subA);
  assert.strictEqual(fromA?.ownerRepo, 'acme/mono');
});

test('repos enumerates resolved entries', async () => {
  const a = path.join('/', 'ws', 'a');
  const b = path.join('/', 'ws', 'b');
  const git = fakeGit({
    [a]: { root: a, remote: 'https://github.com/acme/a.git' },
    [b]: { root: b, remote: 'https://github.com/acme/b.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(a), folder(b)]);
  await map.init();

  assert.deepStrictEqual(
    map
      .repos()
      .map((r) => r.ownerRepo)
      .sort(),
    ['acme/a', 'acme/b'],
  );
});

test('recorder is invoked for resolved remotes only', async () => {
  const withRemote = path.join('/', 'ws', 'app');
  const noRemote = path.join('/', 'ws', 'plain');
  const git = fakeGit({
    [withRemote]: {
      root: withRemote,
      remote: 'https://github.com/acme/app.git',
    },
    [noRemote]: { root: noRemote, remote: '' },
  });
  const recorded: [string, string][] = [];
  const map = new WorkspaceMap(
    git.run,
    () => [folder(withRemote), folder(noRemote)],
    (ownerRepo, root) => recorded.push([ownerRepo, root]),
  );
  await map.init();

  assert.deepStrictEqual(recorded, [['acme/app', withRemote]]);
});

test('a throwing recorder does not break folder resolution', async () => {
  const root = path.join('/', 'ws', 'app');
  const git = fakeGit({
    [root]: { root, remote: 'https://github.com/acme/app.git' },
  });
  const map = new WorkspaceMap(
    git.run,
    () => [folder(root)],
    () => {
      throw new Error('registry unavailable');
    },
  );
  await map.init();
  assert.strictEqual(
    map.resolve(uri(path.join(root, 'x.ts')))?.ownerRepo,
    'acme/app',
  );
});

test('ready resolves after init completes and gates resolve', async () => {
  const root = path.join('/', 'ws', 'app');
  const git = fakeGit({
    [root]: { root, remote: 'https://github.com/acme/app.git' },
  });
  const map = new WorkspaceMap(git.run, () => [folder(root)]);
  const initDone = map.init();
  await map.ready();
  await initDone;
  assert.ok(map.resolve(uri(path.join(root, 'x.ts'))));
});
