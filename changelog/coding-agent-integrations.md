### Breaking

- `nullify integrate windsurf` is removed. Windsurf is now Devin Desktop: use `nullify integrate devin`.

### Added

- `nullify integrate` sets up GitHub Copilot CLI (`copilot`), Gemini CLI (`gemini`), Google Antigravity (`antigravity`), OpenCode 2 (`opencode`), Kiro (`kiro`), Devin (`devin`), JetBrains Junie (`junie`) and Visual Studio (`visual-studio`), and shows how to add Nullify to Xcode (`xcode`).
- `nullify integrate all` finds the coding agents on this computer and sets up each one.
- `nullify integrate <agent> --scope user` also adds the hooks of Cursor, Copilot, Gemini CLI, Antigravity, OpenCode, Kiro, Devin and Junie. The hooks check package installs, commits and pushes before they run, and scan each changed file for secrets. They keep the hooks that you already have.
- `nullify hooks stop --hook <agent>` checks the uncommitted changes for secrets and package policy when a coding agent finishes, and tells the agent what to repair. It reports each problem once in a session, names the files that it could not scan, and uses no AI.
- `nullify packages check`, `nullify git check-hook`, `nullify secrets scan-file` and `nullify hooks session-start` accept `--hook` for `copilot`, `gemini`, `antigravity`, `opencode`, `kiro`, `devin` and `junie`.
- `nullify integrate --managed --print` prints the policy file of GitHub Copilot CLI and the system settings of Gemini CLI.
- The plugins for Claude Code and Codex, and the managed hooks of Claude Code, Codex and Cursor, run the check at the end of a turn.

### Fixed

- The pre-commit hook of `nullify hooks install` scans the staged changes for secrets when you are signed out or your Nullify has no Git policy, and says what it did not check. Before, it let the commit through with no message.
- The secret scan of changes says when git fails, in place of "not in a git repository", and leaves out the lines that a merge brings in from the other branch.
- The managed hooks of Claude Code on macOS and Linux also check packages in PowerShell commands.
- The secret scan of Claude Code also covers notebook edits.
- `nullify secrets scan-staged` and `/secrets` no longer miss a secret below a changed line that starts with `++ `, and no longer report a secret that was already committed when git uses `diff.mnemonicPrefix`.
- The check of unsafe code in a diff no longer stops at an added line that starts with `++`.
- `nullify hooks session-start` reads the project folder from the hook call, for agents that run hooks in another folder.
- A package check says when the file write of a coding agent has no file name or change that it can read. Before, it said nothing.
