# Terminal interaction checks

These captures show the real CLI running in a macOS pseudo-terminal. Playwright directs keyboard and mouse events to xterm.js. An isolated home, temporary Git project and loopback HTTPS and WebSocket server provide synthetic data. No cloud scan or live model call ran.

[CLI revision](https://github.com/Nullify-Platform/cli/commit/ed33ae4aeab4efe4591023ac745a7f08ab0a3bdd) · [Command results](results.txt) · [Test script](verify.py)

## Replay

Use macOS with Git, OpenSSL, npm, uv and Chrome. For Chromium without Chrome, first run `uvx --from playwright==1.66.0 playwright install chromium`. Build the CLI with `make build` in its own checkout. Run these commands from this evidence checkout.

```sh
npm install --no-save --no-package-lock @xterm/xterm@6.0.0
uv run --script verify.py /absolute/path/to/updated/bin/cli
```

For the comparison, supply the old binary as the first argument and the updated binary as the second. The script writes PNGs and terminal text in `proof/`. Times and rotating hints vary.

| Binary | SHA-256 |
| --- | --- |
| Pre-existing local build | `0da8c25e6c29b06bb4f8dea37451d1611a34f26a3560be3d0d76cfc6c08e3f03` |
| Updated darwin/arm64 | `ba8c759afa807064b2d76ecac20ca18f312a8be940bdbc909a394e75d9878b4a` |

## What passed

- Partial commands neither wrote project instructions nor switched chats. Clearing a chat left nothing to export.
- Arrow keys moved the command highlight and Tab filled the selection. Clicking inside a draft changed `abc` to `adbc` after typing `d`. A wrapped 49-word prompt retained its last word after editing the first.
- Dragging selected text. F2 enabled native terminal selection. A 16-line paste remained editable at 56 columns by 10 rows.
- The selected model ID reached the WebSocket fixture. The agent task description stayed out of the answer. The posture retry cleared a simulated service error.
- The inbox returned two items and a view-only detail. Saved chat navigation reached row 20 and paged to row 21.
- Three invalid scan commands exited with code 4 and zero requests. The valid command sent one simulated start. Campaign pagination retrieved all 11 entries.

## Screenshots

### Before and after
![Before](proof/before.png)
![After](proof/after.png)

### Command and model selection
![Command menu](proof/slash.png)
![Model selector](proof/model.png)

### Team queue and text selection
![Inbox](proof/inbox.png)
![Drag selection](proof/selection.png)

### Editing and resizing
![Wrapped draft](proof/wrapped.png)
![Small terminal](proof/small.png)

### Saved chats
![Chat picker](proof/resume.png)
