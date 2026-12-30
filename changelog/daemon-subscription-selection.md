### Added

- Use `nullify daemon subscriptions list`, `pin` and `auto` to inspect or choose a Claude Code or Codex profile for new linked sessions on an enrolled instance.
- Use `nullify daemon login <claude-code|codex> <name>` to sign in with the provider CLI. Add `--status` to check sign-in without displaying account details.

### Fixed

- When a session has no reported patch or summary, `nullify agent diff` now directs linked-session users to check the machine’s working folder.
