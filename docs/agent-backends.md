# Agent backends for interactive chat

Nullify's hosted WebSocket backend remains the default. Claude Code, Codex and
a compatible local adapter can instead run the agent loop for interactive
customer chat. Nullify still signs in, resolves the organization and performs
the authorized API reads. The external CLI supplies the answer.

The CLI uses an explicit `CLAUDE_CONFIG_DIR` or `CODEX_HOME` first. Otherwise,
it uses the selected Nullify subscription profile on the execution machine,
then the provider's default login if no named profile is selected. A missing
selected profile stops startup. Restart chat to apply a different selection.
For HTTP 429, check the active account and its usage in Claude Code before
retrying. Nullify never switches accounts and replays the prompt automatically.

## Select a backend

Start `nullify` or `nullify chat`, then enter:

```text
/backend
/backend claude-code
```

`/backend` connects to the new backend first, then saves the choice and opens a
new chat on it in the same window. A backend that does not connect is not saved,
and the current chat continues. A switch stops a running reply and puts queued
prompts back in the input. `/backend` shows both the active and saved values. The footer and `/status` identify the
provider that receives your next message. It appears in slash completion, the
command help and the welcome shortcuts. Valid names are `websocket`,
`claude-code`, `codex` and `adapter`. Unknown names and an unconfigured adapter
are rejected without changing the saved selection.

The existing `~/.nullify/config.json` holds the selection. A missing `backend`
uses the managed default when available, then `websocket`. A [managed requirement](managed-settings.md) overrides a saved value. Login and organization changes preserve backend settings.
To recover from an unavailable provider without opening a chat, edit `backend`
to `websocket` in that file. Malformed configuration is reported, not replaced.

`nullify -p`, including piped prompts and JSON output, always uses the hosted
backend. Selecting an external backend does not change scripts or CI behavior.

## Provider setup and behavior

Install the provider CLI yourself and sign in using that provider's instructions.
`claude` or `codex` must be on `PATH`. Provider authentication and charges are
separate from your Nullify login. The CLI does not install a provider, copy
Nullify credentials into its config, or fall back to another provider on failure.

Each turn launches a noninteractive process in a fresh temporary directory,
passes the prompt through stdin, and reads its final answer. Earlier successful
turns are supplied as conversation context. Replies appear at completion;
token-by-token streaming is not implemented. Conversation context stays in
memory and is cleared when you exit. Normal local prompt recall and explicit
`/export` still apply. Provider-side retention follows your provider agreement.

Use `/context` to see the number of completed turns and their combined JSON
size. The conversation, instructions and next prompt share a 1 MiB limit.
Once a reply finishes, use `/clear` or `/new` to clear the transcript and
in-memory context without changing the active provider or login. Prompt
recall and data the provider already received are unaffected. Queued prompts
wait after an error, cancellation or question. Use ↑ to edit the most recent
queued prompt or press Enter on an empty input to send the oldest one.

External sessions have no hosted history, `/resume`, `/model`, local
tools, IDE bridge, hosted approvals or hosted security action commands.
`--resume`, `--continue`, `--model` (except `auto`), `--permission-mode`
and `--ide` are rejected for external sessions.
The provider chooses its default model. Native execution tools are disabled;
this mode is for defensive questions about existing data.

Esc cancels the current turn. Exit cancels outstanding work and revokes its
bridge. On Unix, cancellation kills the process group; on Windows, it kills
the direct process only. A Claude Code, Codex, Cursor or Antigravity turn has no
fixed deadline: it ends when the agent ends, when you stop it, or after 30
minutes without any output. An adapter turn has a five-minute deadline. The
prompt and context together have a 1 MiB limit, an answer has a 4 MiB limit and
one line of a provider stream has a 16 MiB limit. Errors never silently
switch backends. Raw provider diagnostics are withheld because they can echo
credentials or private prompts; check the provider login directly when an
invocation fails.

## Defensive tool boundary

External agents receive exactly these tools:

| Tool | Read |
| --- | --- |
| `nullify_search_findings` | Existing triaged findings |
| `nullify_get_finding` | One finding |
| `nullify_get_finding_triage` | Existing triage analysis |
| `nullify_get_fix_status` | Status of an existing remediation |
| `get_security_posture_summary` | Existing finding counts by severity |
| `get_pentest_report` | An existing completed assessment report |

The bridge has a separate explicit allowlist. It never registers the general
MCP tool sets, resources, prompts, organization selector or any write tool.
Read-only annotations on another tool do not admit it to this bridge. It cannot
start or configure a scan, run an assessment, reproduce a vulnerability or
dispatch work. Report retrieval only reads previously generated data.

The API client uses the same resolved tenant and refreshing authentication as
the chat. Tool arguments cannot switch organization, tenant or host. Existing
API-token restrictions (including GitHub organization scope) apply. The parent
process retains the tenant access token. Children inherit only basic process
settings and a random, per-turn local bridge capability. Built-in backends also
receive their own provider authentication variables. Other `NULLIFY_*`, cloud and GitHub credentials are omitted.

The bridge binds to `127.0.0.1` on a random port, requires its separate bearer
capability, rejects browser origins and unexpected Host headers, and closes
after the turn. Claude receives a private temporary MCP config; Codex reads
the bridge capability from an environment variable. Neither receives a
Nullify tenant token in argv, environment or MCP config.

The installed executable is trusted software running as your user. Environment
filtering and provider tool settings are not an operating-system boundary
against a malicious adapter: it can access files available to that user.
Review a custom adapter before configuring it. The dedicated bridge's scope
remains enforced even if the provider requests an unknown tool.

## Compatible adapter contract

Configure an executable and literal arguments in the existing config, preserving
your `host` and other fields:

```json
{
  "host": "your-existing-nullify-host",
  "backend": "adapter",
  "adapter": ["/absolute/path/to/defensive-adapter", "--noninteractive"]
}
```

Use an absolute executable path for local adapters because execution happens in
a temporary directory. Arguments are passed directly; there is no shell
interpolation. The adapter must:

1. Read the UTF-8 prompt and conversation context from stdin to EOF.
2. Use `NULLIFY_AGENT_MCP_URL` as a Streamable HTTP MCP endpoint, with
   `Authorization: Bearer $NULLIFY_AGENT_MCP_TOKEN` on requests. This capability
   authorizes only the listed defensive reads for this turn.
3. Write only the final UTF-8 answer to stdout and exit zero. Write diagnostics
   to stderr and exit nonzero on failure. Do not persist the bridge capability.
4. Stop when its process is terminated; avoid detached child processes. Respect
   the defensive scope and do not load other tool registries or project hooks.

This contract is not a claim that arbitrary coding products implement it.
Devin compatibility has not been exercised and is not claimed.

## Interfaces and validation

The installed interfaces inspected on 2026-12-14 were Claude Code **2.1.330**
(`claude --help`) and Codex **0.177.3** (`codex exec --help`). Claude uses print
mode, JSON results, restricted mode, no built-in tools, explicit allowed MCP
tools and strict MCP configuration. Codex uses `exec --json`, an ephemeral
session, ignored user config/rules, a read-only sandbox and disabled shell,
shell snapshot and multi-agent features. No permission-bypass flag is used.
Older versions may reject these options; an invocation error is surfaced.

Authoritative references:

- [Claude Code programmatic execution](https://code.claude.com/docs/en/headless)
- [Claude Code CLI reference](https://code.claude.com/docs/en/cli-reference)
- [Codex CLI reference](https://developers.openai.com/codex/cli/reference/)
- [Codex configuration reference](https://developers.openai.com/codex/config-reference/)

Deterministic tests exercise the actual subprocess runner and HTTP MCP entry
point against an inert local API fixture: one successful finding read, an
unknown tool denial, a tenant override denial, credential filtering, exact
catalog membership, cancellation, malformed output and process failures.
Config and command tests cover host-only fallback, persistence across reloads,
login preservation and invalid selections.

After `make build`, run `uv run --script scripts/backend-replay.py` using the
xterm and Chromium setup in `.agents/skills/test-cli-tui/SKILL.md`. It drives
the real CLI in a PTY, selects backends, restarts, calls the bridge through an
inert adapter and checks that `-p` still reaches the hosted fixture. Captures
stay under ignored `bin/tui/`. The replay never contacts a live tenant.

Run `uv run --script scripts/reconnect-replay.py` with the same setup to
check hosted chat recovery. The fixture closes the WebSocket three times
and sends duplicate frames. The test checks each resume cursor and requires
one prompt and one visible reply.

To exercise each installed provider separately against the same inert fixture:

```sh
NULLIFY_TEST_HARNESSES=1 go test ./internal/agentbackend -run 'TestInstalledHarnessesInert/claude-code' -v -count=1
NULLIFY_TEST_HARNESSES=1 go test ./internal/agentbackend -run 'TestInstalledHarnessesInert/codex' -v -count=1
```

These opt-in checks use provider credentials and may incur provider charges.
They contact only the inert fixture for Nullify data. Ordinary `make unit`
does not invoke an LLM. On shared office hosts, run all checks through the
resource admission helper with the default Go cache and one heavy job at a time.

Implementation-time runtime evidence and remaining gaps are recorded in the
draft PR. Inspecting help or passing the adapter fixture does not by itself
establish live Claude Code or Codex compatibility. Live customer tenant reads,
cross-platform process cleanup and provider version drift require separate
validation.

## Native coding sessions

Use `nullify session` to work directly with a coding agent in tmux. These
sessions use the provider's native tools and permissions. The chat bridge,
its read-only tools and `/backend` do not apply. Install tmux and sign in to
the provider on the execution host. For SSH, install the matching Nullify CLI
on that host too and verify `ssh -o ControlPath=none -o BatchMode=yes builder nullify session --help`.
The remote checkout and provider credentials stay there.

```sh
nullify session new docs --agent claude-code
nullify session new tests --server builder --agent codex --dir /srv/project --detach
nullify session list --server builder
nullify session attach tests --server builder
nullify session stop tests --server builder --yes
```

Detach with Ctrl+B then D. The SSH client retries interrupted attachment
without creating another session. Each attach opens its own SSH connection
so keepalives still work if another connection to the host stalls.
An agent exit, host reboot or explicit stop
ends that terminal. Closing the client leaves the tmux session running.
The CLI uses the per-user tmux server `nullify-cli` with no custom tmux
configuration. Managed devices require [explicit approval of destinations](managed-settings.md).

Use `uv run --script scripts/session-replay.py` with the same xterm setup to
test native sessions. It runs real tmux with a private socket, two fixture
providers and a local stand-in for SSH. It verifies a checkout with spaces in
its path, per-session profiles, safeguards against stopping the wrong session
and the same provider process answering after reconnection. Use `--binary`
to test another build. No provider login or network connection is required.
