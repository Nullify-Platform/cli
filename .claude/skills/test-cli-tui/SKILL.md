---
name: test-cli-tui
description: Test the Nullify CLI full-screen chat with real keyboard and mouse input, inspect terminal layout, reproduce interaction bugs, and capture before and after screenshots. Use for changes to ./bin/cli and internal/tui.
---

# Test the Nullify CLI TUI

Run from the CLI repository root. The replay connects the real executable to a pseudo-terminal (PTY). Playwright drives xterm.js in Chromium. A loopback HTTPS and WebSocket fixture supplies synthetic credentials, model choices, chats and action items in a temporary home and Git project. Keep the fixture host, temporary credentials and chat-only trust choice when adding scenarios.

## Run the replay

Use macOS or Linux with Git, npm, uv and OpenSSL supporting `req -addext`. Use a binary built from the revision under test. The repository build command is `make build`. If a parent workspace supplies build or resource instructions, follow those when preparing the executable.

Install the terminal library once per checkout. On macOS the script uses Google Chrome when installed. Otherwise install the matching Playwright browser with `uvx --from playwright==1.66.0 playwright install chromium`.

```sh
npm install --prefix bin/tui --no-save --no-package-lock --ignore-scripts --no-audit --no-fund @xterm/xterm@6.0.0
PYTHONDONTWRITEBYTECODE=1 uv run --script .agents/skills/test-cli-tui/scripts/replay.py
```

The replay captures the welcome screen at 110×30 and 52×16. It drags across an action label, fills a command by clicking each column and checks that the only action item request came from Home and no chat message was sent. It also verifies undo and clearing a draft. At 52×18, it checks that the question and the end of the reply stay visible together.

The replay pages through twelve synthetic file matches and inserts a path halfway through a draft. It checks that Enter fills the path before a slash command can run.

For `/model`, the replay cancels a click and confirms another choice with Enter. It verifies the next message’s model ID. For `/resume`, it clicks and scrolls at 42×10, filters across two pages and checks the exact chat history request after Enter. Esc and typing must leave the history request count unchanged.

The replay checks priority order in `/tickets`, opens `/reviews --help` and uses F3 and F4 to move between the session list and Home.

For `/inbox reviews`, a fixture replaces `gh`. Check the two PR authors, the selected link and that no Manager request was sent.

For `/inbox` and `/campaigns`, the replay checks each Manager read and verifies that no new prompt was sent. It opens the second action item with the mouse and Enter, verifies the end of a long question and its linked finding and PR, then returns to the same row. It also checks a filtered team across pages, empty states and refresh at 42×10. The campaign fixture includes three mapped findings. Esc closes a list and puts the page in the transcript for selection.

For `/search`, the replay opens a vault excerpt, checks page numbers and cycles through cached sources. It counts the API requests and checks that a denied index stays distinct from an empty result. Ticket search must only query the ticket workbench. For `/integrations`, it selects Slack by mouse, pages through channels at 46×12 and returns to the same row before opening Linear. It verifies the cursor and checks that no chat message was sent.

For `/repo`, click Repo context on the welcome screen and open a project. Check that this uses only the repository lookup and context request. Select a linked account to inspect its network summary, resize to 48×13 and open the coverage row. Check that Esc restores the selection, a denied account leaves the list usable and `/network` reads just the requested account. No chat message or scan should be sent.

For Assistant, press Ctrl+Space from the network panel and check that a synthetic model lists running agents. Decline its follow-up pause request. Check that the fixture receives no writes. Send the Ctrl+Shift+Space terminal sequence, resize to 42×10 and verify both drafts. Set xterm to send Option as Meta on Mac. Reopen with F6, cancel the Alt+V microphone prompt and check that Alt+F moves forward one word in a draft. Clear the draft and use Alt+F and `/agents` to inspect the running job. No microphone or live model is required.

The default candidate is `./bin/cli`. Append `--binary /path/to/candidate` to select another build. Append `--baseline /path/to/old/cli` to capture the same action-items question in an earlier build before exercising the candidate. Use a separate worktree or saved executable for the baseline.

Read the printed `bin/tui/run-*/` path. A successful candidate produces 43 PNGs, matching terminal text files and `PASS terminal replay`. A baseline adds `before.png` and its text. If a running scenario fails, inspect `failure.png`, `failure.txt` and the assertion. An initial posture error is intentional and exercises recovery.

## Add a scenario

Adapt `exercise` in [scripts/replay.py](scripts/replay.py). Add any synthetic routes or WebSocket frames to `Fixture`. [scripts/terminal.py](scripts/terminal.py) exposes the terminal controls. Coordinates start at column 1, row 1. Locate rows by visible text after each reflow.

For example, insert this check with an empty prompt and no menu open.

```python
await t.paste("abc")
await t.click(4, await t.row("❯ abc"))
await t.keys.type("d")
await t.expect("adbc")
await t.shot("caret")
await t.key("Control+c")
```

- Use `t.key("ArrowDown")` for a key, `t.keys.type("/")` for typing, `t.paste(text)` for bracketed paste and `t.submit("/inbox")` to submit. Await each operation.
- Use `await t.drag((1, row), (42, row))` and check the copy hint. After F2, inspect `await t.page.evaluate("t.getSelection()")` for native selection. Toggle F2 again to return mouse input to the CLI.
- Use `await t.resize(56, 10)` to resize both the PTY and emulator. Wait for the intended content with `await t.expect(text)` before capturing. Check the effect of an action, such as the outgoing `modelId` or the edited draft, in addition to the highlight.

## Review evidence

Inspect the PNGs for clipping, focus, spacing and selection contrast. Compare text for expected content, allowing for time and rotating hints. Report the tested revision, operating system, terminal dimensions and observed assertions. Identify the synthetic backend and any gaps such as live provider access or OS clipboard behavior. Keep captures under the ignored `bin/` directory and share only reviewed evidence when requested.
