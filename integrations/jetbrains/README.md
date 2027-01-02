# Nullify for JetBrains IDEs

Nullify product security in your IDE. The plugin drives the public
[`nullify` CLI](https://github.com/Nullify-Platform/cli) and reads its output.
It holds no Nullify token, sends no telemetry and calls no Nullify endpoint:
every action runs as `nullify ...` under your own CLI login, so your Nullify
role decides what you can do.

## Requirements

- A JetBrains IDE of version 2026.2 or later.
- A [current `nullify` CLI release](https://github.com/Nullify-Platform/cli/releases/latest)
  on your PATH (or set its path in the settings), signed in with
  `nullify auth login`.
- For problems in the editor: an IDE with the platform language server client
  and a CLI that has `nullify lsp`. The plugin asks the CLI for it first, and
  tells you one time when the CLI needs an update. The rest of the plugin works
  without them.
- For the commit and push checks: the Git plugin. For the chat and the sign-in:
  the Terminal plugin.

## What it does

| Area | What you get | CLI command it runs |
| --- | --- | --- |
| Sign-in | The status bar shows if you are signed in. Sign in, sign out, change host | `whoami`, `auth login` (in the terminal), `auth logout`, `auth switch` |
| Editor | Problems for secrets, findings and changed packages, with hover and quick fixes | `lsp` |
| Findings | The Nullify tool window: this repository's open findings by priority, with filters | `findings list` |
| Go to Line | The line of the finding. A double click or Enter does the same | none |
| Explain | The triage report in a tab | `findings triage` |
| Fix with Nullify | A finished fix, or a new fix run after you confirm, as a diff you accept or reject per file | `findings fix-diff`, `fix` |
| Allowlist | False positive, accepted risk, already fixed or other, with a reason | `findings allowlist` |
| Create Ticket | After you confirm | `findings create-ticket` |
| Open in Nullify | The finding in your dashboard | none |
| Review My Changes | A security review of your local change. A review that stops early shows what it found and says so | `review` |
| Commit check | Secrets and package policy in the change | `secrets scan-staged`, `git check-commit` |
| Push check | The policy of your organisation on the outgoing commits | `git check-push` |
| Chat | The Nullify chat in the IDE terminal | `chat` |
| Set Up Coding Agents | Connects Junie and the agents on your computer, after it shows every change | `integrate` |

**Set Up Coding Agents** offers the agents that your CLI can set up, in one of
two places:

- **For your user account** (`--scope user`) also adds the checks before an
  install, a commit and a push, for the agents that have them.
- **For this project** (`--scope project`) connects the agents and adds no
  checks.

The checks of Claude Code and Codex come with the Nullify plugin for that agent,
which you add with the commands in the list of changes. The result names each
agent that got no checks.

The plugin shows only normalized Nullify findings: never a scanner name or a
rule id.

## Commit and push checks

| Result | Commit | Push |
| --- | --- | --- |
| No problem | Goes on, with no message | Goes on, with no message |
| Your policy denies the change | Stops, with the reason. There is no "commit anyway" | Stops, with the reason |
| A secret is on an added line | Stops, and asks. You can commit anyway | Decided by your policy |
| Your policy has a warning | Goes on, and shows the warning | Goes on, and shows the warning |
| The check could not run, or did not read a file | Goes on, with a warning | Goes on, with a warning |

The secrets check runs on your computer and works when you are signed out. The
commit check reads exactly the files and lines that you selected, in a
temporary git index, and does not change your own index. With the Git staging
area on, it reads the staged changes. A very large file, and a file outside a
Git repository, is not checked, and the warning names it. A binary file has no
text to check, so it gives no warning.

The push check gives the CLI the push address without its password or token.

The IDE does not tell plugins when a push also sends tags, so the push check
does not cover tags that **Push tags** adds.

## Trusted projects

In a project that you do not trust, the plugin runs neither git nor the CLI in
the project folder, and the language server does not start. A commit or a push
from such a project shows a warning that it was not checked. The sign-in state
still works, because it runs from your home folder.

## Settings

**Settings | Tools | Nullify**. The settings belong to the IDE on this
computer. A project cannot change them.

| Setting | Default | Purpose |
| --- | --- | --- |
| Path to the nullify CLI | empty | An absolute path. When it is empty, the plugin looks on the PATH of your login shell and then in the standard install folders, so it also works when macOS starts the IDE from the Dock. |
| Dashboard address | empty | Your dashboard, when Nullify cannot work it out from the host. |
| Show Nullify results in the editor | on | Start the language server. |
| Scan open files for secrets on this computer | on | |
| Check changed packages in manifests | on | |
| Most findings to read | 500 | For each repository, at most 2000. |
| Check secrets and package policy before a commit | on | |
| Check the policy of your organisation before a push | on | |

## Develop

```sh
make test      # unit tests and platform tests
make package   # build/distributions/nullify-jetbrains-<version>.zip
make check     # build, test, package and the JetBrains plugin verifier
./gradlew runIde
```

The build needs JDK 25, which Gradle downloads when it is not there. The tests
use a stand-in for the CLI in `src/test/resources/fake-cli`, which needs
`git` and `python3`.
