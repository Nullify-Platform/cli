### Added

- The agent host reports what each session offers: its terminal, its browser, port previews, and the pause and takeover commands. A Codex session has no terminal, a port preview needs Chrome or Chromium on the host, and a host that sends metadata only offers no live streams. A session lists its browser also before the agent starts one.
- Each option of an approval request says what it means: allow once, allow always, reject once, reject always, or a choice.

### Fixed

- The agent host answers a command, an answer or a live view that it does not know with `unsupported`, so Nullify can say that the CLI on the host needs an update. Before, the host wrote a log line and Nullify waited.
- When the Nullify instance does not speak the protocol version of the CLI, the agent host says so. Before, it said that the instance does not support agent link.
