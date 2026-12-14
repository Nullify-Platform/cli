# Finding context in the Nullify CLI

Playwright drove a local build through xterm.js and a macOS PTY. All project data, credentials and services are synthetic. The welcome screen deliberately exercises recovery from unavailable posture data. The baseline is 641554d. The updated build is c2d07a6. The version labels in the images identify local builds based on their starting commits.

## Welcome and search at 92 × 22

| Before | After |
| --- | --- |
| ![Home before](before-home.png) | ![Home with search and integrations](home.png) |
| ![Search before](before-search.png) | ![Search results grouped in rounds](search.png) |

## From result to source

Click the document and press Enter to read the excerpt and page range. Esc returns to the list. Tab switches sources using the same results.

![Vault match with page numbers](document.png)

Use `/search --source tickets checkout` to see external ticket references and linked findings.

![Selected ticket and finding](tickets.png)

## Integration directories

Use `/integrations` and select a connected provider. Esc returns to the same row.

![Integration status and Slack shortcut](connections.png)

| Slack at 46 × 12 | Linear at 46 × 12 |
| --- | --- |
| ![Channel visibility and membership](slack.png) | ![Linear team identifier](linear.png) |

## Restricted access

A denied source has its own message. Results from other accessible sources stay available.

![Denied search source](denied.png)
