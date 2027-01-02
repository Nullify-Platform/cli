import { timingSafeEqual } from 'crypto';
import { realpath } from 'fs/promises';
import * as http from 'http';
import type { AddressInfo } from 'net';
import * as path from 'path';
import type { Duplex } from 'stream';
import { WebSocket, WebSocketServer, type RawData } from 'ws';

import { PROTOCOL_VERSION } from './lockfile';

// The IDE bridge server (ide-protocol.md sections 2-5). It listens on
// 127.0.0.1 only, checks every upgrade (path, token, Origin, Host and
// subprotocol) before any frame is read, and serves JSON-RPC 2.0 requests
// from the CLI through a BridgeHost. It never writes a file.

export const BRIDGE_PATH = '/nullify-ide';
export const SUBPROTOCOL = 'nullify-ide.v1';
export const TOKEN_HEADER = 'x-nullify-ide-token';
// STOP_GRACE_MS is how long stop waits for clients to answer the 1001 close
// before it drops them.
const STOP_GRACE_MS = 1000;

export const MAX_FRAME_BYTES = 4 * 1024 * 1024;
export const MAX_CONNECTIONS = 8;
export const MAX_CONTENT_BYTES = 2 * 1024 * 1024;
export const SELECTION_INTERVAL_MS = 250;
const MAX_PATHS = 200;
const MAX_ID_CHARS = 128;
const MAX_TITLE_CHARS = 200;

export const ErrorCode = {
  parse: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  outsideWorkspace: -32001,
  notFound: -32002,
  busy: -32003,
  cancelled: -32004,
} as const;

export class BridgeError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = 'BridgeError';
  }
}

export interface Position {
  readonly line: number;
  readonly character: number;
}

export interface Range {
  readonly start: Position;
  readonly end: Position;
}

export interface EditorContext {
  readonly activeFile: {
    path: string;
    languageId: string;
    dirty: boolean;
  } | null;
  readonly selection: {
    path: string;
    range: Range;
    text: string;
    truncated?: boolean;
  } | null;
  readonly workspaceFolders: readonly string[];
}

export interface FileDiagnostics {
  readonly path: string;
  readonly diagnostics: readonly {
    range: Range;
    severity: 'error' | 'warning' | 'information' | 'hint';
    message: string;
    source?: string;
    code?: string;
  }[];
}

export interface OpenDiffParams {
  readonly diffId: string;
  readonly path: string;
  readonly originalContent: string | null;
  readonly proposedContent: string;
  readonly title: string;
}

export type DiffOutcome =
  | { readonly outcome: 'accepted'; readonly content: string }
  | { readonly outcome: 'rejected' };

// BridgeHost is the editor side. Paths it gets are already checked to be
// inside the workspace folders. openDiff rejects with BridgeError(cancelled)
// when the user closes the diff without a choice.
export interface BridgeHost {
  info(): { ideName: string; ideVersion: string; extensionVersion: string };
  workspaceFolders(): readonly string[];
  getContext(): EditorContext;
  getDiagnostics(paths: readonly string[]): {
    files: FileDiagnostics[];
    truncated: boolean;
  };
  hasOpenDiff(filePath: string): boolean;
  openDiff(params: OpenDiffParams): Promise<DiffOutcome>;
  closeDiff(diffId: string): boolean;
  openFile(filePath: string, line?: number, character?: number): Promise<void>;
}

// isInsideFolders reports whether p is an absolute path inside one of the
// folders (or one of the folders itself), after resolving "." and "..".
export function isInsideFolders(
  p: string,
  folders: readonly string[],
): boolean {
  if (!path.isAbsolute(p) || p.includes('\0')) {
    return false;
  }
  const fold = (s: string): string =>
    process.platform === 'win32' ? s.toLowerCase() : s;
  const target = fold(path.resolve(p));
  return folders.some((f) => {
    const rel = path.relative(fold(path.resolve(f)), target);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  });
}

// realPathOf resolves the links in the part of p that exists on disk and keeps
// the rest, so a file that openDiff would create still resolves.
async function realPathOf(p: string): Promise<string> {
  const tail: string[] = [];
  let existing = path.resolve(p);
  for (;;) {
    try {
      return path.join(await realpath(existing), ...tail);
    } catch {
      const parent = path.dirname(existing);
      if (parent === existing) {
        return path.join(existing, ...tail);
      }
      tail.unshift(path.basename(existing));
      existing = parent;
    }
  }
}

// resolvesInsideFolders reports whether p is inside one of the folders both as
// written and after resolving links on disk, so a link in the workspace cannot
// lead outside it.
export async function resolvesInsideFolders(
  p: string,
  folders: readonly string[],
): Promise<boolean> {
  if (!isInsideFolders(p, folders)) {
    return false;
  }
  const [real, realFolders] = await Promise.all([
    realPathOf(p),
    Promise.all(folders.map(realPathOf)),
  ]);
  return isInsideFolders(real, realFolders);
}

// tokenMatches compares the offered token with the expected one in constant
// time for equal lengths.
export function tokenMatches(
  offered: string | string[] | undefined,
  expected: string,
): boolean {
  if (typeof offered !== 'string') {
    return false;
  }
  const a = Buffer.from(offered, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

// upgradeRefusal returns why an upgrade request is refused, or undefined
// when it may connect.
export function upgradeRefusal(
  req: Pick<http.IncomingMessage, 'url' | 'headers'>,
  port: number,
  token: string,
): string | undefined {
  if (req.url !== BRIDGE_PATH) {
    return 'path';
  }
  if (req.headers.origin !== undefined) {
    return 'origin';
  }
  const host = req.headers.host;
  if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
    return 'host';
  }
  if (!tokenMatches(req.headers[TOKEN_HEADER], token)) {
    return 'token';
  }
  const protocols = (req.headers['sec-websocket-protocol'] ?? '')
    .split(',')
    .map((s) => s.trim());
  if (!protocols.includes(SUBPROTOCOL)) {
    return 'subprotocol';
  }
  return undefined;
}

type JsonRpcId = string | number;

interface Connection {
  readonly ws: WebSocket;
  initialized: boolean;
  readonly diffs: Set<string>;
}

export class BridgeServer {
  private readonly http: http.Server;
  private readonly wss: WebSocketServer;
  private readonly connections = new Set<Connection>();
  private port = 0;
  private selectionTimer: NodeJS.Timeout | undefined;
  private lastSelectionSent = 0;

  constructor(
    private readonly host: BridgeHost,
    private readonly token: string,
    private readonly log: (line: string) => void = () => undefined,
  ) {
    this.wss = new WebSocketServer({
      noServer: true,
      maxPayload: MAX_FRAME_BYTES,
      perMessageDeflate: false,
      handleProtocols: (protocols) =>
        protocols.has(SUBPROTOCOL) ? SUBPROTOCOL : false,
    });
    this.http = http.createServer((_req, res) => {
      res.writeHead(404, { Connection: 'close' });
      res.end();
    });
    this.http.on('upgrade', (req, socket, head) =>
      this.onUpgrade(req, socket, head),
    );
  }

  // start listens on 127.0.0.1 on a port the system picks and returns it.
  start(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.http.once('error', reject);
      this.http.listen(0, '127.0.0.1', () => {
        this.http.off('error', reject);
        this.port = (this.http.address() as AddressInfo).port;
        resolve(this.port);
      });
    });
  }

  stop(): Promise<void> {
    if (this.selectionTimer) {
      clearTimeout(this.selectionTimer);
    }
    for (const c of this.connections) {
      this.closeConnection(c, 1001);
    }
    return new Promise((resolve) => {
      const grace = setTimeout(() => {
        for (const c of this.connections) {
          c.ws.terminate();
        }
        this.http.closeAllConnections?.();
      }, STOP_GRACE_MS);
      grace.unref();
      this.wss.close();
      this.http.close(() => {
        clearTimeout(grace);
        resolve();
      });
    });
  }

  connectionCount(): number {
    return this.connections.size;
  }

  // selectionChanged sends ide/selectionChanged to every initialized
  // connection, at most once per SELECTION_INTERVAL_MS. The last change in an
  // interval is the one sent.
  selectionChanged(): void {
    if (this.selectionTimer) {
      return;
    }
    const wait = Math.max(
      0,
      this.lastSelectionSent + SELECTION_INTERVAL_MS - Date.now(),
    );
    this.selectionTimer = setTimeout(() => {
      this.selectionTimer = undefined;
      this.lastSelectionSent = Date.now();
      const ready = [...this.connections].filter((c) => c.initialized);
      if (ready.length === 0) {
        return;
      }
      const params = this.host.getContext();
      for (const c of ready) {
        this.send(c, {
          jsonrpc: '2.0',
          method: 'ide/selectionChanged',
          params,
        });
      }
    }, wait);
  }

  private onUpgrade(
    req: http.IncomingMessage,
    socket: Duplex,
    head: Buffer,
  ): void {
    const refusal = upgradeRefusal(req, this.port, this.token);
    if (refusal || this.connections.size >= MAX_CONNECTIONS) {
      this.log(
        `bridge: refused a connection (${refusal ?? 'too many connections'})`,
      );
      const status = refusal === 'token' ? '401 Unauthorized' : '403 Forbidden';
      socket.end(
        `HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
      );
      socket.destroy();
      return;
    }
    this.wss.handleUpgrade(req, socket, head, (ws) => this.onConnection(ws));
  }

  private onConnection(ws: WebSocket): void {
    const conn: Connection = { ws, initialized: false, diffs: new Set() };
    this.connections.add(conn);
    this.log('bridge: the Nullify CLI connected');
    ws.on('message', (data: RawData, isBinary: boolean) => {
      if (isBinary) {
        this.closeConnection(conn, 1003);
        return;
      }
      void this.onMessage(conn, data.toString());
    });
    ws.on('close', () => {
      this.connections.delete(conn);
      for (const id of conn.diffs) {
        this.host.closeDiff(id);
      }
      conn.diffs.clear();
      this.log('bridge: the Nullify CLI disconnected');
    });
    ws.on('error', (err) =>
      this.log(`bridge: connection error: ${err.message}`),
    );
  }

  private closeConnection(c: Connection, code: number): void {
    try {
      c.ws.close(code);
    } catch {
      c.ws.terminate();
    }
  }

  private send(c: Connection, msg: object): void {
    if (c.ws.readyState === WebSocket.OPEN) {
      c.ws.send(JSON.stringify(msg));
    }
  }

  private reply(c: Connection, id: JsonRpcId | null, result: unknown): void {
    this.send(c, { jsonrpc: '2.0', id, result });
  }

  private fail(
    c: Connection,
    id: JsonRpcId | null,
    code: number,
    message: string,
  ): void {
    this.send(c, { jsonrpc: '2.0', id, error: { code, message } });
  }

  private async onMessage(c: Connection, text: string): Promise<void> {
    let msg: unknown;
    try {
      msg = JSON.parse(text);
    } catch {
      this.fail(c, null, ErrorCode.parse, 'Parse error');
      return;
    }
    if (typeof msg !== 'object' || msg === null || Array.isArray(msg)) {
      this.fail(c, null, ErrorCode.invalidRequest, 'Invalid request');
      return;
    }
    const m = msg as Record<string, unknown>;
    const hasId = 'id' in m;
    const id = m['id'];
    const validId =
      (typeof id === 'string' && id.length <= MAX_ID_CHARS) ||
      Number.isSafeInteger(id);
    if (
      m['jsonrpc'] !== '2.0' ||
      typeof m['method'] !== 'string' ||
      (hasId && !validId)
    ) {
      this.fail(
        c,
        validId ? (id as JsonRpcId) : null,
        ErrorCode.invalidRequest,
        'Invalid request',
      );
      return;
    }
    if (!hasId) {
      return;
    }
    const params = m['params'] ?? {};
    if (
      typeof params !== 'object' ||
      params === null ||
      Array.isArray(params)
    ) {
      this.fail(
        c,
        id as JsonRpcId,
        ErrorCode.invalidParams,
        'params must be an object',
      );
      return;
    }
    try {
      const result = await this.dispatch(
        c,
        m['method'],
        params as Record<string, unknown>,
      );
      this.reply(c, id as JsonRpcId, result);
    } catch (err) {
      if (err instanceof BridgeError) {
        this.fail(c, id as JsonRpcId, err.code, err.message);
        return;
      }
      this.log(`bridge: ${String(err)}`);
      this.fail(
        c,
        id as JsonRpcId,
        ErrorCode.invalidRequest,
        'The editor could not handle the request',
      );
    }
  }

  private async dispatch(
    c: Connection,
    method: string,
    p: Record<string, unknown>,
  ): Promise<unknown> {
    if (method === 'initialize') {
      if (!Number.isSafeInteger(p['protocolVersion'])) {
        throw new BridgeError(
          ErrorCode.invalidParams,
          'protocolVersion must be an integer',
        );
      }
      c.initialized = true;
      return {
        protocolVersion: PROTOCOL_VERSION,
        ...this.host.info(),
        workspaceFolders: this.host.workspaceFolders(),
        capabilities: {
          context: true,
          selectionNotifications: true,
          diagnostics: true,
          openDiff: true,
          openFile: true,
        },
      };
    }
    if (!c.initialized) {
      throw new BridgeError(ErrorCode.invalidRequest, 'Send initialize first');
    }
    switch (method) {
      case 'ide/getContext':
        return this.host.getContext();
      case 'ide/getDiagnostics':
        return this.host.getDiagnostics(await this.paths(p['paths']));
      case 'ide/openDiff':
        return this.openDiff(c, p);
      case 'ide/closeDiff': {
        const diffId = this.diffId(p['diffId']);
        if (!c.diffs.has(diffId) || !this.host.closeDiff(diffId)) {
          throw new BridgeError(
            ErrorCode.notFound,
            'No open diff with that id',
          );
        }
        return {};
      }
      case 'ide/openFile': {
        const file = await this.workspacePath(p['path']);
        const line = this.optionalIndex(p['line'], 'line');
        const character = this.optionalIndex(p['character'], 'character');
        await this.host.openFile(file, line, character);
        return {};
      }
      default:
        throw new BridgeError(ErrorCode.methodNotFound, 'Method not found');
    }
  }

  private async openDiff(
    c: Connection,
    p: Record<string, unknown>,
  ): Promise<unknown> {
    const diffId = this.diffId(p['diffId']);
    const file = await this.workspacePath(p['path']);
    const original = p['originalContent'];
    const proposed = p['proposedContent'];
    const title = p['title'] ?? '';
    if (original !== null && typeof original !== 'string') {
      throw new BridgeError(
        ErrorCode.invalidParams,
        'originalContent must be a string or null',
      );
    }
    if (typeof proposed !== 'string') {
      throw new BridgeError(
        ErrorCode.invalidParams,
        'proposedContent must be a string',
      );
    }
    if (typeof title !== 'string') {
      throw new BridgeError(ErrorCode.invalidParams, 'title must be a string');
    }
    if (
      Buffer.byteLength(proposed, 'utf8') > MAX_CONTENT_BYTES ||
      (original !== null &&
        Buffer.byteLength(original, 'utf8') > MAX_CONTENT_BYTES)
    ) {
      throw new BridgeError(
        ErrorCode.invalidParams,
        'The content is larger than 2 MiB',
      );
    }
    if (this.host.hasOpenDiff(file)) {
      throw new BridgeError(
        ErrorCode.busy,
        'A diff for this file is already open',
      );
    }
    c.diffs.add(diffId);
    try {
      const outcome = await this.host.openDiff({
        diffId,
        path: file,
        originalContent: original,
        proposedContent: proposed,
        title: title.slice(0, MAX_TITLE_CHARS),
      });
      return outcome.outcome === 'accepted'
        ? { diffId, outcome: 'accepted', content: outcome.content }
        : { diffId, outcome: 'rejected' };
    } finally {
      c.diffs.delete(diffId);
    }
  }

  private diffId(v: unknown): string {
    if (
      typeof v !== 'string' ||
      v === '' ||
      v.length > MAX_ID_CHARS ||
      !/^[A-Za-z0-9._:-]+$/.test(v)
    ) {
      throw new BridgeError(
        ErrorCode.invalidParams,
        'diffId must be a short id',
      );
    }
    return v;
  }

  private async workspacePath(v: unknown): Promise<string> {
    if (typeof v !== 'string' || v === '' || v.length > 4096) {
      throw new BridgeError(
        ErrorCode.invalidParams,
        'path must be an absolute path',
      );
    }
    if (!(await resolvesInsideFolders(v, this.host.workspaceFolders()))) {
      throw new BridgeError(
        ErrorCode.outsideWorkspace,
        'The path is outside the workspace folders',
      );
    }
    return path.resolve(v);
  }

  private async paths(v: unknown): Promise<string[]> {
    if (v === undefined || v === null) {
      return [];
    }
    if (!Array.isArray(v) || v.length > MAX_PATHS) {
      throw new BridgeError(
        ErrorCode.invalidParams,
        `paths must be a list of at most ${MAX_PATHS} paths`,
      );
    }
    return Promise.all(v.map((p) => this.workspacePath(p)));
  }

  private optionalIndex(v: unknown, name: string): number | undefined {
    if (v === undefined || v === null) {
      return undefined;
    }
    if (!Number.isSafeInteger(v) || (v as number) < 0) {
      throw new BridgeError(
        ErrorCode.invalidParams,
        `${name} must be a non-negative integer`,
      );
    }
    return v as number;
  }
}
