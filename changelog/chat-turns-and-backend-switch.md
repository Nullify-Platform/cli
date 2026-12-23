### Changed

- A chat turn on the `claude-code`, `codex`, `cursor-agent` or `antigravity` backend no longer stops after 5 minutes or 4 MiB of stream output. It ends when the agent ends, when you stop it, or after 30 minutes without any output.
- The next prompt sends the results of all `!` commands since the last one, up to 32 KiB. Before, it sent only the last result. When the prompt is too long to hold all of them, it sends the newest ones that fit and says so.

### Fixed

- The chat on the `gateway` backend no longer crashes on the first message in a folder that you did not trust, or with an API token. It answers without local tools.
- `/backend` in the chat connects first and saves the backend only when the connection works. Before, a refused backend became the default. A switch now starts a clean chat: it stops the running reply, puts queued prompts back in the input, asks for folder trust when the new backend has local tools, and no longer crashes on a `!` command when the new backend has none. A chat that started with `--continue`, `--resume` or `--ide` can switch.
- On Windows, the external agents get `Path` and the other base variables of Windows, so a command shim finds its programs.
- The `gateway` chat runs no tool of a reply whose connection ended early, and says so. It also runs no cut tool call of a reply that ended early for another reason, such as the length limit, a full context window or a refusal, and says why the reply ended.
- An approval in the `gateway` chat waits for your answer. Before, it expired after 2 minutes. After **Decide later**, `/approvals` opens it again. The time limit of a tool starts after the approval, and a shell command can use its own limit of up to 10 minutes, also when it prints nothing. The approval of a platform tool shows the whole input, and not only its first 200 bytes. A request that is too long to show in full can only be denied, in the chat too, and the model is told to split it.
