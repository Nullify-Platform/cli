# Nullify IDE bridge protocol (version 1)

This document is the contract between the Nullify CLI (`nullify`, the terminal chat) and a Nullify editor
extension (VS Code, Cursor and other VS Code forks; JetBrains later). It follows the model of the Claude Code IDE
bridge: the extension is the server, the CLI is the client.

With the bridge, the CLI:

- knows the active file and the selection when the user sends a prompt,
- reads the editor's diagnostics (problems),
- opens a proposed edit as a diff in the editor, where the user accepts or rejects it,
- opens a file at a line.

The bridge never carries a Nullify credential. The CLI sends nothing to the extension that the extension does not
already have on disk (paths in the workspace and proposed file content).

## 1. Discovery

1. When the extension activates, it starts a WebSocket server that listens on `127.0.0.1` only (never `0.0.0.0`,
   never `::`), on a port the operating system picks (port 0).
2. It makes 32 random bytes with a cryptographic random source and encodes them as 64 lowercase hex characters. This
   is the `authToken`. It makes a new token each time the server starts.
3. It creates the directory `~/.nullify/ide/` with mode `0700` if it does not exist. On Windows it uses
   `%USERPROFILE%\.nullify\ide\` and relies on the user profile ACL.
4. It writes the lock file `~/.nullify/ide/<port>.lock` with mode `0600`. It writes the file to a temporary name in
   the same directory and renames it, so a reader never sees a partial file.
5. It deletes the lock file when the extension deactivates or the server stops. It also deletes a lock file it finds
   at start whose `pid` is not a live process.

Lock file content (UTF-8 JSON, one object, at most 64 KiB):

```json
{
  "protocolVersion": 1,
  "pid": 41234,
  "ideName": "Visual Studio Code",
  "ideVersion": "1.107.0",
  "extensionVersion": "0.1.0",
  "transport": "ws",
  "port": 53817,
  "authToken": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "workspaceFolders": ["/Users/dev/src/payments-api"]
}
```

| Field | Type | Rule |
|---|---|---|
| `protocolVersion` | integer | `1` for this document. The CLI ignores a lock file with a higher major version and says so in `/ide`. |
| `pid` | integer | The process id of the editor's extension host. The CLI skips the file when the process is not alive. |
| `ideName`, `ideVersion`, `extensionVersion` | string | Shown to the user. Never trusted for any decision. |
| `transport` | string | `"ws"`. Any other value: the CLI skips the file. |
| `port` | integer | Must equal the `<port>` in the file name. The CLI skips a file where they differ. |
| `authToken` | string | 64 hex characters. |
| `workspaceFolders` | string[] | Absolute paths of the open workspace folders, cleaned, no trailing separator. |

### What the CLI checks before it uses a lock file

The CLI uses a lock file only when all of these are true:

- The file is a regular file (not a symbolic link), owned by the current user, with no group or other permission
  bits (mode `0600` or stricter). The directory is owned by the current user and has no group or other write bit.
- The JSON parses, `transport` is `"ws"`, `port` matches the file name and `authToken` is 64 hex characters.
- `pid` is a live process.
- The CLI's working folder is inside one of `workspaceFolders`, or one of them is inside the working folder.

When more than one file matches, `/ide` lists them and the user picks one. When exactly one matches, `/ide` connects
to it. The CLI never connects on its own at start; the user runs `/ide` (or `/ide <port>`) once per session.
`nullify --ide` connects at start when exactly one lock file matches.

## 2. Connection

The CLI opens `ws://127.0.0.1:<port>/nullify-ide` with these request headers:

| Header | Value |
|---|---|
| `X-Nullify-IDE-Token` | the `authToken` from the lock file |
| `Sec-WebSocket-Protocol` | `nullify-ide.v1` |

The extension must refuse the upgrade (HTTP 401 or 403, then close) when any of these is true:

- `X-Nullify-IDE-Token` is missing or differs from `authToken`. Compare in constant time.
- An `Origin` header is present. Browsers always send one, the CLI never does. This blocks web pages, including DNS
  rebinding attacks.
- The `Host` header is not `127.0.0.1:<port>` or `localhost:<port>`.
- The path is not `/nullify-ide`.
- `nullify-ide.v1` is not among the offered subprotocols.

The extension accepts at most one CLI connection per terminal process at a time, and at most 8 connections in total.
Messages are WebSocket text frames, at most 4 MiB each. Either side closes the connection on a larger frame.

## 3. Messages

The bridge uses JSON-RPC 2.0. Each WebSocket text frame holds exactly one JSON-RPC object (no batches).

- A request has `jsonrpc`, `id` (a string or an integer), `method` and `params` (an object).
- A response has `jsonrpc`, the same `id` and either `result` or `error` (`{code, message}`).
- A notification has no `id` and gets no response.

The CLI sends requests. The extension sends responses and notifications. The extension does not send requests to
the CLI in version 1.

Paths are absolute, use the platform's separator, and are cleaned. Lines and characters are zero-based, in UTF-16
code units (as in VS Code and LSP). A range is `{"start": {"line", "character"}, "end": {"line", "character"}}`.

### Error codes

| Code | Meaning |
|---|---|
| `-32700` | Parse error |
| `-32600` | Invalid request |
| `-32601` | Method not found (an older extension; the CLI then treats the capability as absent) |
| `-32602` | Invalid params |
| `-32001` | Path is outside the workspace folders |
| `-32002` | Not found (no such file, or no open diff with that id) |
| `-32003` | Busy (a diff for the same path is already open) |
| `-32004` | Cancelled (the editor closed the diff without a choice, or the CLI sent `ide/closeDiff`) |

### 3.1 `initialize` (CLI to extension, first message)

Params:

```json
{ "protocolVersion": 1, "clientName": "nullify-cli", "clientVersion": "0.34.0", "cwd": "/Users/dev/src/payments-api" }
```

Result:

```json
{
  "protocolVersion": 1,
  "ideName": "Visual Studio Code",
  "ideVersion": "1.107.0",
  "extensionVersion": "0.1.0",
  "workspaceFolders": ["/Users/dev/src/payments-api"],
  "capabilities": { "context": true, "selectionNotifications": true, "diagnostics": true, "openDiff": true, "openFile": true }
}
```

The extension answers any other method before `initialize` with `-32600`. The CLI uses only the capabilities set to
`true`.

### 3.2 `ide/getContext` (CLI to extension)

The CLI calls it when the user sends a prompt. Params: `{}`.

Result:

```json
{
  "activeFile": { "path": "/Users/dev/src/payments-api/src/db.js", "languageId": "javascript", "dirty": false },
  "selection": {
    "path": "/Users/dev/src/payments-api/src/db.js",
    "range": { "start": { "line": 5, "character": 0 }, "end": { "line": 9, "character": 2 } },
    "text": "const q = `SELECT * FROM users WHERE id = ${id}`;\n..."
  },
  "workspaceFolders": ["/Users/dev/src/payments-api"]
}
```

- `activeFile` is `null` when no text editor is active, or when the active file is outside the workspace folders.
- `selection` is `null` when the selection is empty. `text` is at most 16 KiB of UTF-8; the extension cuts it on a
  character boundary and sets `"truncated": true`.
- The CLI adds the path, the range and the selected text to the prompt as client context. Before it does, it runs the
  same local secrets scan as for tool output and withholds the text when the scan finds a secret, or when the file
  is a sensitive file (`.env`, keys and similar) by the CLI's own rules.

### 3.3 `ide/selectionChanged` (extension to CLI, notification)

Params: the same object as the `ide/getContext` result. The extension sends it at most every 250 ms while the
selection or the active editor changes. The CLI shows the selection in its status line ("db.js:6-10 selected"). It
sends nothing to the Nullify server until the user sends a prompt.

### 3.4 `ide/getDiagnostics` (CLI to extension)

Params: `{ "paths": ["/abs/path"] }`. `paths` is optional; empty or absent means all open files.

Result:

```json
{
  "files": [
    {
      "path": "/Users/dev/src/payments-api/src/db.js",
      "diagnostics": [
        {
          "range": { "start": { "line": 5, "character": 12 }, "end": { "line": 5, "character": 40 } },
          "severity": "error",
          "message": "Unsafe template literal in SQL query.",
          "source": "eslint",
          "code": "security/detect-sql"
        }
      ]
    }
  ],
  "truncated": false
}
```

- `severity` is `error`, `warning`, `information` or `hint`.
- At most 200 files and 1000 diagnostics in total. `message` is at most 2 KiB. Set `truncated` when anything was cut.
- Only files inside the workspace folders. A path outside them gives `-32001`.

### 3.5 `ide/openDiff` (CLI to extension)

The CLI calls it when the agent proposes a write or an edit and the user chose to review it in the editor. The
response comes only when the user decides, so the CLI waits with no time limit and stays able to cancel.

Params:

```json
{
  "diffId": "01JF2X8Y9Z...",
  "path": "/Users/dev/src/payments-api/src/db.js",
  "originalContent": "...current file content, or null for a new file...",
  "proposedContent": "...file content after the edit...",
  "title": "Nullify: parameterise the user query"
}
```

- `diffId` is unique per request (the CLI uses a ULID).
- `originalContent` is what the CLI read from disk when it made the proposal. The extension shows the left side from
  this value, not from disk.
- The extension opens a diff editor (left: original, read-only; right: proposed, editable) with Accept and Reject
  actions. It must not write the file itself.
- At most 2 MiB per content field, and the whole request, after JSON encoding, must fit in one 4 MiB frame (section 2). The CLI does not offer the editor diff when either limit is passed.

Result:

```json
{ "diffId": "01JF2X8Y9Z...", "outcome": "accepted", "content": "...final right-hand side..." }
```

- `outcome` is `accepted` or `rejected`.
- On `accepted`, `content` is the right-hand side as the user left it (they may have edited it). The CLI writes this
  content through its own write path: the same permission rules, the same checkpoint for `/rewind`, and the same
  check that the file did not change on disk since the proposal.
- On `rejected`, `content` is absent. The CLI tells the agent that the user rejected the edit.
- When the user closes the diff tab without a choice, the extension answers with error `-32004`. The CLI treats it as
  a rejection.
- A second `ide/openDiff` for a path that has an open diff gets `-32003`.

### 3.6 `ide/closeDiff` (CLI to extension)

Params: `{ "diffId": "..." }`. Closes the diff tab; the pending `ide/openDiff` then answers `-32004`. The CLI calls
it when the user decides in the terminal first, or presses esc. Result: `{}`. An unknown id gives `-32002`.

### 3.7 `ide/openFile` (CLI to extension)

Params: `{ "path": "/abs/path", "line": 41, "character": 0 }` (`line` and `character` optional). Opens the file and
reveals the position. Result: `{}`. A path outside the workspace folders gives `-32001`.

## 4. Lifecycle

- The CLI sends `initialize`, then uses the methods. It sends a WebSocket ping every 30 s; the extension answers with
  a pong (the WebSocket library does this).
- When the connection drops, the CLI says so once ("The editor connection closed") and continues without the editor.
  `/ide` reconnects.
- When the user runs `/ide off`, the CLI closes the connection with status 1000.
- When the extension stops, it closes every connection with status 1001 and deletes its lock file.

## 5. Security rules (both sides)

- Listen on `127.0.0.1` only. Use a fresh 64-hex token per start. Keep the lock file `0600` in a `0700` directory.
- Refuse a request with an `Origin` header, a wrong `Host`, a wrong path, a missing subprotocol or a wrong token.
- Never send a Nullify access token, refresh token, API key or the content of `~/.nullify/credentials.json` over the
  bridge. Neither side needs one.
- The extension limits every path to its workspace folders. The CLI limits every path it sends to its trusted folder
  and the folders added with `/add-dir`.
- Text from the editor (selection, diagnostics) is data. The CLI fences it as untrusted client context in the prompt,
  in the same way as local tool output.
- The extension never writes a file because of a bridge message. All writes go through the CLI, its permission rules
  and its checkpoints.

## 6. Versioning

- Additive changes (a new optional field, a new method, a new capability flag) keep `protocolVersion` 1. A side
  ignores fields it does not know.
- A change that breaks a field or a method raises `protocolVersion`. The CLI then refuses the connection with "This
  editor extension needs a newer Nullify CLI. Run nullify update."

## 7. CLI commands that the extension calls

The extension also runs the CLI as a process. These commands have stable output.

### 7.1 Capabilities: `nullify version -o json`

```json
{ "version": "0.34.0", "commit": "…", "built": "…", "capabilities": ["chat.ide.v1", "packages.check.json.v1", "…"] }
```

`capabilities` is a sorted list of strings. An extension checks for the string it needs and treats a missing field
as "none". Version 1 strings:

| Capability | Meaning |
|---|---|
| `chat.ide.v1` | `nullify chat --ide` connects to the bridge (this document, protocol version 1). |
| `packages.check.json.v1` | `nullify packages check ... --json` prints the shape in 7.3. |
| `packages.check.hook.claude-code`, `.codex`, `.cursor` | `nullify packages check --hook <agent>` reads that agent's hook input. |
| `secrets.scan-file.hook.claude-code`, `.codex`, `.cursor` | `nullify secrets scan-file --hook <agent>` reads that agent's hook input. |
| `doctor.managed`, `doctor.managed.report` | `nullify doctor --managed` and its `--report` option. |

An older CLI has no `capabilities` field. For `chat.ide.v1` the extension may also check that `nullify chat --help`
lists `--ide`.

### 7.2 Chat with the bridge: `nullify chat --ide`

Opens the terminal chat and connects to the bridge at start when exactly one lock file matches the working folder
(section 1). When none or several match, the chat says why and runs without the bridge; `/ide` connects later.

### 7.3 Package policy: `nullify packages check <ecosystem> <name>[@version] --json`

Also accepts `<ecosystem>:<name>[@version]` and several packages. `--json` is the same as `-o json`. The CLI install
guardrail, the agent hooks and the extension all take their verdict from this command, so verdicts match.

```json
{
  "schemaVersion": 1,
  "verdict": "deny",
  "packages": [
    {
      "ecosystem": "npm",
      "name": "event-stream",
      "version": "3.3.6",
      "verdict": "deny",
      "action": "block",
      "rule": "malware",
      "reasons": ["Known malicious version."],
      "exceptionUrl": "",
      "requestable": false,
      "source": "policy"
    }
  ],
  "warnings": []
}
```

| Field | Values |
|---|---|
| `verdict` (top level) | `deny` if any package is `deny`; else `unknown` if any is `unknown`; else `warn` if any is `warn`; else `allow`. |
| `packages[].verdict` | `allow` (the policy allows it), `deny` (the policy blocks or hides it), `warn` (the organisation has no package policy, or the ecosystem is not covered), `unknown` (a git or URL source, Nullify could not be reached, or the version could not be resolved). |
| `packages[].action` | The policy action: `allow`, `block`, `hide`, or empty when no policy answered. |
| `packages[].source` | `policy`, `no-policy`, `not-covered`, `unverified` (git or URL source), `unavailable`. |
| `exceptionUrl`, `requestable` | Where to ask for an exception, and whether one can be asked for. |

Exit codes: 0 `allow` or `warn`, 1 `deny`, 3 `unknown`, 4 usage error. The managed deny setting makes both `unknown` and `warn` deny at the top level
(`requiredGuardrails.packagePolicyUnavailable: "deny"`, see `docs/managed-settings.md`).
