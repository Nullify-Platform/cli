import * as assert from 'assert';
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import * as path from 'path';
import { after, before, describe, test } from 'node:test';
import { WebSocket } from 'ws';

import { newToken } from './lockfile';
import {
  BridgeError,
  BridgeServer,
  ErrorCode,
  isInsideFolders,
  MAX_FRAME_BYTES,
  resolvesInsideFolders,
  SUBPROTOCOL,
  TOKEN_HEADER,
  type BridgeHost,
  type DiffOutcome,
  type OpenDiffParams,
} from './server';

const ROOT = path.resolve('/ws/app');
const FILE = path.join(ROOT, 'src', 'db.js');

// FakeHost records calls. openDiff waits until the test settles it.
class FakeHost implements BridgeHost {
  opened: OpenDiffParams[] = [];
  closed: string[] = [];
  files: { path: string; line?: number; character?: number }[] = [];
  private settle = new Map<string, (o: DiffOutcome | Error) => void>();

  info() {
    return { ideName: 'Test', ideVersion: '1.0.0', extensionVersion: '0.1.0' };
  }
  workspaceFolders() {
    return [ROOT];
  }
  getContext() {
    return {
      activeFile: { path: FILE, languageId: 'javascript', dirty: false },
      selection: null,
      workspaceFolders: [ROOT],
    };
  }
  getDiagnostics(paths: readonly string[]) {
    return {
      files: paths.map((p) => ({ path: p, diagnostics: [] })),
      truncated: false,
    };
  }
  hasOpenDiff(p: string) {
    return this.opened.some((o) => o.path === p) && this.settle.size > 0;
  }
  openDiff(p: OpenDiffParams): Promise<DiffOutcome> {
    this.opened.push(p);
    return new Promise((resolve, reject) => {
      this.settle.set(p.diffId, (o) =>
        o instanceof Error ? reject(o) : resolve(o),
      );
    });
  }
  decide(id: string, o: DiffOutcome | Error) {
    this.settle.get(id)?.(o);
    this.settle.delete(id);
  }
  closeDiff(id: string) {
    this.closed.push(id);
    const had = this.settle.has(id);
    this.decide(id, new BridgeError(ErrorCode.cancelled, 'closed'));
    return had;
  }
  async openFile(p: string, line?: number, character?: number) {
    this.files.push({ path: p, line, character });
  }
}

interface Client {
  ws: WebSocket;
  call(
    method: string,
    params?: unknown,
  ): Promise<{ result?: unknown; error?: { code: number } }>;
  next(): Promise<Record<string, unknown>>;
}

function connect(
  port: number,
  headers: Record<string, string>,
  protocols: string[] = [SUBPROTOCOL],
  urlPath = '/nullify-ide',
): Promise<Client | number> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}${urlPath}`, protocols, {
      headers,
    });
    ws.once('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
    ws.once('error', reject);
    ws.once('open', () => {
      const queue: Record<string, unknown>[] = [];
      const waiters: ((m: Record<string, unknown>) => void)[] = [];
      ws.on('message', (d) => {
        const m = JSON.parse(d.toString()) as Record<string, unknown>;
        const w = waiters.shift();
        if (w) {
          w(m);
        } else {
          queue.push(m);
        }
      });
      const next = (): Promise<Record<string, unknown>> =>
        new Promise((r) => {
          const m = queue.shift();
          if (m) {
            r(m);
          } else {
            waiters.push(r);
          }
        });
      let id = 0;
      const call = async (method: string, params: unknown = {}) => {
        id += 1;
        ws.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
        return (await next()) as { result?: unknown; error?: { code: number } };
      };
      resolve({ ws, call, next });
    });
  });
}

describe('bridge server', () => {
  const token = newToken();
  const host = new FakeHost();
  const server = new BridgeServer(host, token);
  let port = 0;
  const good = (): Record<string, string> => ({ [TOKEN_HEADER]: token });

  before(async () => {
    port = await server.start();
  });
  after(async () => {
    await server.stop();
  });

  const refusals: {
    name: string;
    headers: () => Record<string, string>;
    protocols?: string[];
    urlPath?: string;
    want: number;
  }[] = [
    { name: 'no token', headers: () => ({}), want: 401 },
    {
      name: 'a wrong token',
      headers: () => ({ [TOKEN_HEADER]: newToken() }),
      want: 401,
    },
    {
      name: 'a token of another length',
      headers: () => ({ [TOKEN_HEADER]: token.slice(1) }),
      want: 401,
    },
    {
      name: 'an Origin header (a web page)',
      headers: () => ({ ...good(), Origin: 'https://evil.example' }),
      want: 403,
    },
    {
      name: 'a rebound Host header',
      headers: () => ({ ...good(), Host: `evil.example:${port}` }),
      want: 403,
    },
    { name: 'another path', headers: good, urlPath: '/other', want: 403 },
    {
      name: 'a query on the path',
      headers: good,
      urlPath: '/nullify-ide?x=1',
      want: 403,
    },
    { name: 'no subprotocol', headers: good, protocols: [], want: 403 },
  ];
  for (const tc of refusals) {
    test(`refuses ${tc.name}`, async () => {
      assert.strictEqual(
        await connect(port, tc.headers(), tc.protocols, tc.urlPath),
        tc.want,
      );
    });
  }

  test('a request before initialize is refused, then methods work', async () => {
    const c = (await connect(port, good())) as Client;
    const outside = path.resolve('/etc/passwd');
    const steps: [
      string,
      unknown,
      (r: { result?: unknown; error?: { code: number } }) => unknown,
      unknown,
    ][] = [
      ['ide/getContext', {}, (r) => r.error?.code, ErrorCode.invalidRequest],
      [
        'initialize',
        { protocolVersion: 1, clientName: 'nullify-cli' },
        (r) => (r.result as { capabilities: unknown }).capabilities,
        {
          context: true,
          selectionNotifications: true,
          diagnostics: true,
          openDiff: true,
          openFile: true,
        },
      ],
      [
        'ide/getContext',
        {},
        (r) => (r.result as { activeFile: { path: string } }).activeFile.path,
        FILE,
      ],
      [
        'ide/getDiagnostics',
        { paths: [FILE] },
        (r) =>
          (r.result as { files: { path: string }[] }).files.map((f) => f.path),
        [FILE],
      ],
      [
        'ide/getDiagnostics',
        { paths: [outside] },
        (r) => r.error?.code,
        ErrorCode.outsideWorkspace,
      ],
      [
        'ide/getDiagnostics',
        { paths: [path.join(ROOT, '..', 'other', 'x.js')] },
        (r) => r.error?.code,
        ErrorCode.outsideWorkspace,
      ],
      ['ide/openFile', { path: FILE, line: 4 }, (r) => r.result, {}],
      [
        'ide/openFile',
        { path: FILE, line: -1 },
        (r) => r.error?.code,
        ErrorCode.invalidParams,
      ],
      [
        'ide/openFile',
        { path: 'relative.js' },
        (r) => r.error?.code,
        ErrorCode.outsideWorkspace,
      ],
      [
        'ide/closeDiff',
        { diffId: 'nope' },
        (r) => r.error?.code,
        ErrorCode.notFound,
      ],
      ['ide/write', {}, (r) => r.error?.code, ErrorCode.methodNotFound],
    ];
    const got: unknown[] = [];
    for (const [method, params, pick] of steps) {
      got.push(pick(await c.call(method, params)));
    }
    assert.deepStrictEqual(
      got,
      steps.map((s) => s[3]),
    );
    c.ws.close();
  });

  test('openDiff answers when the user decides and refuses a second diff for the path', async () => {
    const c = (await connect(port, good())) as Client;
    await c.call('initialize', { protocolVersion: 1 });
    c.ws.send(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 'd1',
        method: 'ide/openDiff',
        params: {
          diffId: 'D1',
          path: FILE,
          originalContent: 'a',
          proposedContent: 'b',
          title: 'Fix',
        },
      }),
    );
    await new Promise((r) => setTimeout(r, 50));
    const busy = await c.call('ide/openDiff', {
      diffId: 'D2',
      path: FILE,
      originalContent: 'a',
      proposedContent: 'c',
    });
    host.decide('D1', { outcome: 'accepted', content: 'b2' });
    const accepted = await c.next();
    assert.deepStrictEqual(
      [busy.error?.code, accepted],
      [
        ErrorCode.busy,
        {
          jsonrpc: '2.0',
          id: 'd1',
          result: { diffId: 'D1', outcome: 'accepted', content: 'b2' },
        },
      ],
    );
    c.ws.close();
  });

  test('a connection cannot close a diff another connection opened', async () => {
    const owner = (await connect(port, good())) as Client;
    const other = (await connect(port, good())) as Client;
    await owner.call('initialize', { protocolVersion: 1 });
    await other.call('initialize', { protocolVersion: 1 });
    owner.ws.send(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 7,
        method: 'ide/openDiff',
        params: {
          diffId: 'D7',
          path: path.join(ROOT, 'c.js'),
          originalContent: 'a',
          proposedContent: 'b',
        },
      }),
    );
    await new Promise((r) => setTimeout(r, 50));
    const res = await other.call('ide/closeDiff', { diffId: 'D7' });
    assert.deepStrictEqual(
      [res.error?.code, host.closed.includes('D7')],
      [ErrorCode.notFound, false],
    );
    host.decide('D7', { outcome: 'rejected' });
    owner.ws.close();
    other.ws.close();
  });

  test('a closed connection closes its open diffs', async () => {
    const c = (await connect(port, good())) as Client;
    await c.call('initialize', { protocolVersion: 1 });
    c.ws.send(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 9,
        method: 'ide/openDiff',
        params: {
          diffId: 'D9',
          path: path.join(ROOT, 'b.js'),
          originalContent: null,
          proposedContent: 'x',
        },
      }),
    );
    await new Promise((r) => setTimeout(r, 50));
    c.ws.close();
    await new Promise((r) => setTimeout(r, 100));
    assert.ok(host.closed.includes('D9'));
  });

  test('a frame larger than 4 MiB closes the connection', async () => {
    const c = (await connect(port, good())) as Client;
    const code = await new Promise<number>((resolve) => {
      c.ws.once('close', (code) => resolve(code));
      c.ws.send('x'.repeat(MAX_FRAME_BYTES + 1));
    });
    assert.strictEqual(code, 1009);
  });

  test('a binary frame closes the connection', async () => {
    const c = (await connect(port, good())) as Client;
    const code = await new Promise<number>((resolve) => {
      c.ws.once('close', (code) => resolve(code));
      c.ws.send(Buffer.from('{}'), { binary: true });
    });
    assert.strictEqual(code, 1003);
  });

  test('selection changes are sent at most once per interval', async () => {
    const c = (await connect(port, good())) as Client;
    await c.call('initialize', { protocolVersion: 1 });
    let count = 0;
    c.ws.on('message', () => (count += 1));
    for (let i = 0; i < 20; i += 1) {
      server.selectionChanged();
    }
    await new Promise((r) => setTimeout(r, 400));
    assert.strictEqual(count, 1);
    c.ws.close();
  });
});

describe('isInsideFolders', () => {
  const root = path.resolve('/ws/app');
  const cases: [string, boolean][] = [
    [path.join(root, 'a.js'), true],
    [root, true],
    [path.join(root, '..', 'app2', 'a.js'), false],
    [path.resolve('/ws/app2/a.js'), false],
    ['a.js', false],
    [`${path.join(root, 'a.js')}\0`, false],
  ];
  for (const [p, want] of cases) {
    test(JSON.stringify(p), () =>
      assert.strictEqual(isInsideFolders(p, [root]), want),
    );
  }
});

describe('resolvesInsideFolders', () => {
  // base holds a workspace folder, a folder outside it, a link in the
  // workspace to that outside folder, and a link to the workspace itself.
  const base = mkdtempSync(path.join(tmpdir(), 'nullify-bridge-'));
  const root = path.join(base, 'app');
  const outside = path.join(base, 'secrets');
  mkdirSync(path.join(root, 'src'), { recursive: true });
  mkdirSync(outside);
  writeFileSync(path.join(root, 'src', 'db.js'), '');
  writeFileSync(path.join(outside, 'id_rsa'), '');
  symlinkSync(outside, path.join(root, 'linked'), 'dir');
  symlinkSync(root, path.join(base, 'app-link'), 'dir');
  const cases: [string, string, string, boolean][] = [
    ['a file in the workspace', root, path.join(root, 'src', 'db.js'), true],
    [
      'a new file in the workspace',
      root,
      path.join(root, 'src', 'new.js'),
      true,
    ],
    [
      'a file through a link out of the workspace',
      root,
      path.join(root, 'linked', 'id_rsa'),
      false,
    ],
    [
      'a new file through a link out of the workspace',
      root,
      path.join(root, 'linked', 'new.js'),
      false,
    ],
    [
      'a workspace opened through a link',
      path.join(base, 'app-link'),
      path.join(base, 'app-link', 'src', 'db.js'),
      true,
    ],
  ];
  for (const [name, folder, p, want] of cases) {
    test(name, async () =>
      assert.strictEqual(await resolvesInsideFolders(p, [folder]), want),
    );
  }
});
