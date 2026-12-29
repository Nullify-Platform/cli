# Language server

`nullify lsp` is a server for the Language Server Protocol 3.17. An editor starts it and talks to it over stdin and stdout. You do not run it by hand.

It shows three kinds of results in the file that you have open, all with the source `Nullify`:

| Result | Where it comes from | Login |
|--------|---------------------|-------|
| Secrets | A scan of the open file on your computer. The text never leaves it. | No |
| Findings | The open findings of this repository in Nullify | Yes |
| Packages | Dependencies that a manifest adds or changes since the last commit, checked for known problems and against the package firewall of your organisation | Yes |

A finding stays on its line when you add or remove lines around it. It goes away when you change the line, and comes back when you undo the change.

To sign in, run `nullify auth login` in a terminal, then run the refresh command in the editor. Your organisation comes from the owner of the git remote. `--org`, `--host` and the environment variables of the other commands also work.

## Start it from an editor

Run `nullify lsp`. The server also accepts `--stdio`, which some editors add. Send the options in `initializationOptions`:

```json
{ "findings": true, "secrets": true, "packages": true, "findingsLimit": 500, "trusted": true }
```

| Option | Default | Meaning |
|--------|---------|---------|
| `findings`, `secrets`, `packages` | `true` | Show this kind of result |
| `findingsLimit` | `500` | The most findings to load, up to 2000 |
| `trusted` | `true` | Set `false` when the user does not trust the folder. Then only the secrets scan of open files runs: no git, no other file and no network. To change it, start the server again. |

The server sends whole-document diagnostics (`textDocument/publishDiagnostics`) and supports hover, quick fixes and commands. A document larger than 2,000,000 bytes gets no secrets scan, and a manifest shows results for its first 500 changed dependencies. Positions count UTF-16 code units. Logs go to stderr. The server ends when the editor closes stdin or when the process in `processId` ends.

## Commands

`workspace/executeCommand` takes one object with the `type` and `id` of a finding. Both are in the `data` of its diagnostic and in `nullify/findings`.

| Command | Arguments | What it does |
|---------|-----------|--------------|
| `nullify.refresh` | none | Loads everything again |
| `nullify.explainFinding` | `type`, `id` | Gets the report |
| `nullify.fixFinding` | `type`, `id`, optional `start` | Gets the fix as an edit, or starts one |
| `nullify.allowlistFinding` | `type`, `id`, `kind`, `reason` | Allowlists the finding for the organisation. `kind` is `UserFalsePositive`, `UserAssumeRisk`, `UserFixed` or `UserOther`. `reason` has 1 to 1000 characters. |
| `nullify.createTicket` | `type`, `id` | Creates a ticket |
| `nullify.openInNullify` | `type`, `id` | Opens the finding in the dashboard |

Arguments that are not valid give the error `-32602`, and nothing runs. Every other result is an object with `status` and `message`:

| `status` | Meaning |
|----------|---------|
| `ok` | Done. Explain adds `title`, `markdown` and `url`. Open adds `url` and `opened`. |
| `ready` | The fix is in `edit`, a `WorkspaceEdit`, with `title`, `explanation`, `files` and `url` |
| `applied` | The editor applied the fix |
| `needsStart` | There is no fix yet. Ask the user, then send the command again with `"start": true`. |
| `started` | A fix runs and arrives as a pull request |
| `declined` | The user said no |
| `busy` | The same command already runs for this finding |
| `signedOut`, `untrusted`, `unsupported`, `error` | Nothing was done, or it is not known. `message` says why. |

A change is sent once and never repeated. The server shows its result with `window/showMessage`. `$/cancelRequest` stops the wait, not a change that has started.

### Confirmation

By default the server asks the user with `window/showMessageRequest` before it allowlists, creates a ticket, starts a fix or applies one. When the editor cannot ask, nothing changes.

An editor with its own dialogs says so in the client capabilities:

```json
{ "experimental": { "nullify": { "dialogs": true } } }
```

The server then does not ask. The editor must do these things:

- Allowlist: ask for the kind and the reason, and add them to the arguments. The arguments in the quick fix have only `type` and `id`.
- Create ticket: ask before it sends the command.
- Fix: for `needsStart`, ask with the text in `message`. For `ready`, show the change and apply `edit` when the user agrees.
- Explain and open: show `markdown` and open `url`.

## List the findings

The request `nullify/findings` returns the open findings of the repository, for a list in the editor. Its optional parameter `{"uri": "file:///..."}` selects the repository of a file or folder when more than one is open.

```json
{
  "repository": "acme/web",
  "findings": [
    {
      "type": "sast", "id": "01ABC", "title": "SQL injection", "priority": "URGENT", "severity": "high",
      "path": "src/app.py", "startLine": 4, "endLine": 4, "url": "https://app.nullify.ai/findings?id=01ABC"
    }
  ],
  "status": "ok", "message": "", "total": 1, "truncated": false
}
```

Lines count from 1, and `0` means that the finding has no line. `path` can be empty. `status` is `ok`, `signedOut`, `untrusted`, `noRepository` or `error`. The list is empty for each status except `ok`, so show `message` and not "no findings". `truncated` is `true` when Nullify has more findings than the limit.
