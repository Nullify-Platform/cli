### Added

- A person can open up to 8 terminals and 8 browser tabs of their own on each live session of a linked machine or a sandbox, with every agent, also when the agent opened no browser. A person's tab takes input without a take-over.
- `nullify daemon doctor` checks the daemon, the enrolment, the link, the allowed folders, the agents and the browser, and says what to do about each problem. `nullify daemon status` shows the version, links, approvals, folders, browser and a restart that waits.
- `nullify daemon approvals required` (or `--require-approvals` on `daemon start`, `serve` and `install-service`) makes each new agent session on the machine ask before it acts, whatever its start says. The daemon refuses agent arguments that change the approvals, and starts Claude Code and Codex in a mode that asks.
- `nullify daemon restart` restarts the daemon when no session runs, and first checks that the binary works. A running daemon installs new releases and restarts into them by itself, never while a session runs.
- `nullify agent enroll --root <dir>`, and `nullify agent roots add` with several folders, or with none for the current folder.
- The model of a codex, Nullify, cursor-agent, antigravity or devin session can change with a message.

### Changed

- Only the person who linked a machine, or a person at it, can accept that Claude Code runs there without approvals. Until then nobody else can type in that terminal from Nullify.
- Only the person who opened a browser tab can navigate, use or close it. Other people can watch it, and the agent never gets it.
- Closing a terminal stops all that it started, also background jobs. A process that left it as a daemon runs until the session ends.
- `nullify session new` on the daemon, `/daemon new` and a session that the chat starts run the agent without approvals. Use `--approvals` to make it ask.
- cursor-agent, antigravity and devin run over the Agent Client Protocol, so their approvals reach the person and their sessions stream.

### Fixed

- On Windows, an agent that runs on after a crash of the daemon stays in the list as running and can be stopped.
- A short drop of the agent host connection, and its planned renewal, lose or repeat no event, output or input.
- Every process of an agent stops with its session, also a detached MCP server and also after the daemon crashes.
- A Claude Code session that waits at a start screen (folder trust, or running without approvals) shows a request to the owner of the machine and no longer reads as working. The daemon keeps the owner's answer about running without approvals.
- A request with one option, which Nullify refuses, now has a second option to stop the session. The log names the type, session and field of a message that Nullify refuses.
