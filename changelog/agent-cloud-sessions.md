### Breaking

- `nullify sandbox` is removed, with all of its commands. Use `nullify agent`: `create` is now `start`, `get` is `show`, `logs` is `follow`, `steer` is `send`, `approve` and `deny` are `answer --approve` and `answer --deny`, and `pr` is `publish`. `list`, `templates`, `attach`, `pause`, `resume`, `stop` and `diff` keep their names. `publish` opens a draft unless you pass `--ready`.
- The MCP tools `nullify_list_sandboxes`, `nullify_get_sandbox_diff` and `nullify_create_sandbox` are removed. No MCP tool replaces them: use `nullify agent list --json`, `nullify agent diff` and `nullify agent start --json`.

### Added

- `nullify agent` starts, watches and controls the agent sessions of your organization, in the Nullify sandbox and on linked laptops and servers: `list`, `start`, `templates`, `show`, `follow`, `send`, `answer`, `attach`, `pause`, `resume`, `stop`, `diff`, `publish`, `open` and `delete`. They need a Nullify server that supports cloud agents, and say so on an older one.
- `nullify agent answer` shows the exact tool name and the whole tool call before you decide, and never decides for you.
- `nullify api manager` has commands for the agent session and agent host routes.

### Changed

- `/sandbox` and the agent list of the chat use the same sessions as `nullify agent`. An approval there shows the whole request, and a request that does not fit on the screen gives the command that answers it.
