# Repository context and cloud network posture

The CLI runs in a Linux PTY with a synthetic Git remote and loopback Nullify service. Playwright sends real keyboard and pointer events to xterm.js in Chromium. All accounts, projects and counts are examples.

## From checkout to project

Select **Repo context** on the welcome screen and press Enter. The CLI resolves the current repository and reads its saved context.

![Welcome shortcuts](shortcuts.png)

Select a project to check its directory, languages and purpose. Neither action queries a cloud account.

![Repository context](repo.png)

![Project details](project.png)

## From a linked account to its last assessment

Esc returns to the list. Select a Network row and press Enter. The counts cover the entire account. The example shows partial coverage, so the reported zero for sensitive stores does not establish complete coverage.

![Network overview](network.png)

At 48 × 13, press End to select the last row. Enter opens its explanation. Esc returns to the list, and another Esc restores the selected repository row.

![Coverage at narrow width](coverage.png)
