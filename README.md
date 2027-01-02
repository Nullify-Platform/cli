<p align="center">
  <a href="https://nullify.ai">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/nullify-logo-dark.svg">
      <img src="assets/nullify-logo-light.svg" alt="Nullify" width="320">
    </picture>
  </a>
</p>

<p align="center">
  <strong>The CLI for Nullify — a fully autonomous AI workforce for product security.</strong>
</p>

<p align="center">
  <a href="https://github.com/Nullify-Platform/cli/releases">
    <img src="https://img.shields.io/github/v/release/Nullify-Platform/cli" alt="GitHub release" />
  </a>
  <a href="https://github.com/Nullify-Platform/cli/actions/workflows/release.yml">
    <img src="https://github.com/Nullify-Platform/cli/actions/workflows/release.yml/badge.svg" alt="Release Status" />
  </a>
  <a href="https://docs.nullify.ai">
    <img src="https://img.shields.io/badge/docs-docs.nullify.ai-purple" alt="Documentation" />
  </a>
  <a href="https://opensource.org/licenses/MIT">
    <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License" />
  </a>
  <a href="https://securityscorecards.dev/viewer/?uri=github.com/Nullify-Platform/cli">
    <img src="https://api.securityscorecards.dev/projects/github.com/Nullify-Platform/cli/badge" alt="OpenSSF Scorecard" />
  </a>
  <a href="https://goreportcard.com/report/github.com/nullify-platform/cli">
    <img src="https://goreportcard.com/badge/github.com/nullify-platform/cli" alt="Go Report Card" />
  </a>
</p>

---

Scan, triage, fix, and track security vulnerabilities across your entire stack — from code to cloud — directly from your terminal. The Nullify CLI connects to your [Nullify](https://nullify.ai) instance and gives you access to SAST, SCA, secrets detection, DAST/pentesting, bug hunting, CSPM, AI-powered autofix, and interactive AI security agents.

## Features

- **Interactive chat** — Run `nullify` to work on the code in this folder with Nullify and ask about your organisation's security
- **Unified findings** — Query vulnerabilities across all scanner types (SAST, SCA, secrets, DAST, CSPM) in a single command
- **AI-powered remediation** — Generate fix patches and open PRs automatically
- **CI/CD quality gates** — Block deployments when critical findings are present
- **Pentest requests** — Request a reviewed pentest assessment of an application
- **MCP server** — 50+ tools for AI coding assistants (Claude Code, Cursor, VS Code, and more)
- **Multi-instance support** — Manage multiple Nullify instances and switch between them

## Installation

### macOS / Linux

```sh
curl -sSfL https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh | sh
```

Pre-configure your instance during install:

```sh
curl -sSfL https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh | sh -s -- --host api.acme.nullify.ai
```

Pin a release, for example in CI:

```sh
curl -sSfL https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh | sh -s -- --version v0.28.0
```

Install from an internal copy, for a network with no route to GitHub. Put `checksums.txt`, its signature files and the archives of the release under `<url>/<tag>/`, with the file names of the GitHub release:

```sh
sh install.sh --base-url https://files.example.com/nullify-cli --version v1.2.3
```

`NULLIFY_CLI_DOWNLOAD_URL` sets the same address. It must use https and needs `--version`. The checks of the installer stay the same.

The installer writes `nullify` to `/usr/local/bin` when it can, otherwise to `~/.local/bin`. Without `--version` it asks the GitHub API for the latest release; set `GITHUB_TOKEN` to avoid that API's rate limit on shared CI runners. Unknown options are an error, and `--help` lists the options.

The installer always checks the archive against the release's SHA-256 checksums. When [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.6 or later is installed, it also checks the Sigstore signature of `checksums.txt`, and stops if the signature does not verify or is missing from a release that should have one. Add `--require-signature` to stop also when cosign is missing or older.

### Go

```sh
git clone --branch <release tag> --depth 1 https://github.com/Nullify-Platform/cli.git
cd cli
go build -o nullify ./cmd/cli
```

Then move `nullify` to a directory on your `PATH`. `go install` with a version does not work for this module, because its `go.mod` has a `replace` directive.

### Windows

Download `nullify_windows_amd64.zip` (or `nullify_windows_arm64.zip` for Windows on Arm) from [GitHub Releases](https://github.com/Nullify-Platform/cli/releases), unpack it and add `nullify.exe` to your `PATH`. In Git Bash, the install script above works too. To install for every user, use the MSI below.

### Managed devices (MDM)

Each release has native installers for device management tools. They install the CLI to a path that only administrators can change, which is the path that managed settings and agent hooks call:

| Platform | File | Installs to |
| --- | --- | --- |
| macOS (Apple silicon and Intel) | `nullify_darwin_universal.pkg` | `/opt/nullify/bin/nullify`, linked from `/usr/local/bin/nullify` |
| Windows x64 | `nullify_windows_amd64.msi` | `C:\Program Files\Nullify\bin\nullify.exe`, added to the system `PATH` |
| Windows on Arm | `nullify_windows_arm64.msi` | `C:\Program Files\Nullify\bin\nullify.exe`, added to the system `PATH` |
| Debian, Ubuntu | `nullify_linux_amd64.deb`, `nullify_linux_arm64.deb` | `/opt/nullify/bin/nullify`, linked from `/usr/bin/nullify` |
| RHEL, Fedora, Amazon Linux | `nullify_linux_amd64.rpm`, `nullify_linux_arm64.rpm` | `/opt/nullify/bin/nullify`, linked from `/usr/bin/nullify` |

The latest release is always at `https://github.com/Nullify-Platform/cli/releases/latest/download/<file>`.

The Signing table in each release's notes gives the state of every file. When it says so, the macOS binaries and pkg are signed with an Apple Developer ID and notarized, and the pkg is stapled; the Windows `nullify.exe` and MSIs are Authenticode-signed, so AppLocker and WDAC publisher rules can allow them. A file the table marks unsigned was built without its signing key: check the table before you write a publisher rule.

A file that the table marks unsigned can cause a warning at the first start. That depends on how you download it:

- **Install script on macOS or Linux:** no warning. `curl` does not mark the file as a download from the internet, and the script checks its SHA-256. Use it on a Mac when you can.
- **macOS, file from a browser:** macOS blocks it. Check the checksum and its Sigstore signature ([Verify a download](#verify-a-download)), then install the pkg with the `sudo installer` command below. For the archive, use the install script instead.
- **Windows, file from a browser:** SmartScreen can show "Windows protected your PC". Check the checksum and its Sigstore signature, then run `Unblock-File <file>` in PowerShell before you unpack the zip or start the MSI. On Windows 11, Smart App Control can block an unsigned file, also one from the install script; `Unblock-File` does not change that.
- **MDM:** a tool or a policy that accepts only signed packages refuses it. Test it on one device first.

Install silently:

```sh
# macOS (Jamf, Kandji, Intune and Workspace ONE deploy a signed pkg as is)
sudo installer -pkg nullify_darwin_universal.pkg -target /

# Debian, Ubuntu
sudo apt-get install ./nullify_linux_amd64.deb

# RHEL, Fedora, Amazon Linux
sudo dnf install ./nullify_linux_amd64.rpm
```

```powershell
# Windows (Intune, ConfigMgr, GPO)
msiexec /i nullify_windows_amd64.msi /qn
```

The macOS pkg refuses to install when `/opt/nullify` or `/opt/nullify/bin` is a link, or can be changed by a user other than root. To remove it, run `sudo rm /usr/local/bin/nullify /opt/nullify/bin/nullify && sudo pkgutil --forget ai.nullify.cli`. On Windows, uninstall "Nullify CLI" from Apps or with `msiexec /x`.

### Verify a download

`checksums.txt` lists the SHA-256 of every release file, including the installers. The release workflow signs it with Sigstore (keyless, from GitHub Actions), and GitHub stores SLSA build provenance for every file:

```sh
# The checksums were signed by this repository's release workflow on main
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/Nullify-Platform/cli/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# The files you downloaded match the checksums (shasum -a 256 -c on macOS)
sha256sum --ignore-missing -c checksums.txt

# Build provenance
gh attestation verify nullify_linux_amd64.deb --repo Nullify-Platform/cli
```

Check the platform signatures, only for a file that the Signing table marks as signed (they say nothing useful about an unsigned file):

```sh
# macOS
pkgutil --check-signature nullify_darwin_universal.pkg
spctl --assess --type install --verbose nullify_darwin_universal.pkg
codesign --verify --strict --verbose=2 /opt/nullify/bin/nullify
```

```powershell
# Windows
Get-AuthenticodeSignature nullify_windows_amd64.msi
Get-AuthenticodeSignature "C:\Program Files\Nullify\bin\nullify.exe"
```

cosign 2.6 to 2.x needs `--new-bundle-format` on `verify-blob`; cosign 3 reads the bundle as is.

### Verify

```sh
nullify --version
```

The installer verifies SHA-256 checksums automatically and refuses an archive without one. Binaries are available for Linux, macOS and Windows on amd64 and arm64. A `go install` build reports its module version.

### Upgrade

The CLI updates itself, like Claude Code. At most every 6 hours, a command run in a terminal starts a background process that asks GitHub for the latest release. When the selected host is a self-hosted installation, the process asks the installation which CLI version it ships and uses that release, so that the CLI does not get ahead of the API; an installation that names no version gets no automatic update. When the release is newer than the running CLI, the process downloads the archive for your platform and installs it only if all of these hold:

- the release tag and the release's `checksums.txt` carry a keyless [Sigstore](https://www.sigstore.dev/) signature of this repository's release workflow on `main`
- the archive matches its SHA-256 in `checksums.txt`
- the new binary runs and reports the new version

It then puts the new binary in place of the running one. The next command in a terminal prints one line that says what changed, or why the update could not finish; the same problem is told once. If the CLI cannot write to the directory that holds the binary, it prints the installer steps instead.

`nullify update` installs that release now, with the same checks. `nullify update --version v1.2.3` installs the release that you name, also when it is older. Set `NULLIFY_DISABLE_AUTOUPDATE=1` to stay on it. `nullify update --check` only reports whether a newer release exists and prints the installer command pinned to it (on Windows, the steps for the zip). Update installations in the standard native package locations with their package manager or installer.

On Windows, the updater keeps the previous executable beside the new one as `nullify.exe.old-<n>`. If replacement fails, it tries to restore that backup. If restoration also fails, the error gives the backup path so you can rename it to `nullify.exe` after closing running CLI processes.

Automatic updates are off when stderr is not a terminal (scripts, build agents, an editor that starts `nullify mcp serve`), in CI (`CI` set to anything but `0` or `false`), for `go install` and development builds, for standard native-package locations and for version-manager installs (started through a symlink or in a directory named after its version), and when `NULLIFY_DISABLE_AUTOUPDATE` is set to any value. Pre-releases are never installed automatically. The updater needs HTTPS access to `api.github.com`, GitHub release assets and `tuf-repo-cdn.sigstore.dev`. Sigstore caches its trusted root in `~/.sigstore/root`. The updater requires `checksums.txt.release.sigstore.json`. Releases with only the raw-checksum bundle can still be verified using the download instructions above. To check a release by hand, set `tag` to its exact tag and verify the signed payload:

```sh
{ printf '%s\n' "$tag"; cat checksums.txt; } > release-checksums
cosign verify-blob \
  --certificate-identity https://github.com/Nullify-Platform/cli/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.release.sigstore.json release-checksums
```

## Quick Start

Run `nullify` in a terminal. On a fresh install, press **Enter** if you use [app.nullify.ai](https://app.nullify.ai). Otherwise, enter your dedicated dashboard address or your [self-hosted API URL](#self-hosted-installs).

Use your usual work account in the browser. Return to the terminal and choose an organization if asked. Run `nullify` again to open chat. Run `nullify init` if you also want to connect AI tools in this repository.

```sh
nullify auth status
nullify status
nullify findings
```

## Interactive chat

Run `nullify` with no arguments in a terminal, or `nullify chat`, to open a chat with Nullify.

The default agent backend is Nullify's hosted WebSocket service. Use **`/backend`**
to list backends, or `/backend claude-code`, `/backend codex`, or `/backend adapter`
to switch. The chat connects to the new backend, saves the choice in
`~/.nullify/config.json` and opens a new chat on it in the same window. A backend
that does not connect is not saved. `/backend websocket` restores the default. Older configs
use WebSocket unless [managed policy](docs/managed-settings.md) selects a backend. **`-p` always uses WebSocket**, regardless of this setting.

External backends use your separately installed and authenticated provider CLI
to answer, with a dedicated allowlist of defensive Nullify reads. Prompts and
retrieved findings go to that provider. They have no local coding tools, hosted
chat history or model picker in this mode. See [agent backend setup, adapter
contract and limitations](docs/agent-backends.md). The hosted chat behavior
described below remains the default.

Use `/agent reviewer <task>` for an independent review or `/workflow plan <task>`
for an explorer followed by a planner. Open `/agents` to inspect reports,
stop a job or put its final report in your draft. See [subagents and
workflows](docs/workflows.md) for personal roles and multi-step workflows.

For a native coding terminal, use `nullify session new work --agent codex`
or add `--server builder` to work on a machine you manage. See
[SSH setup, reattachment and session policy](docs/agent-backends.md#native-coding-sessions).

```bash
nullify                                         # open the chat
nullify chat "what are my critical findings in this repo?"
nullify -c                                      # continue the last chat in this folder
nullify chat --resume <chat-id>                 # continue an earlier chat
nullify -p "summarise the open pentest findings" -o json   # one answer, for scripts
git diff | nullify -p -                         # read the prompt from standard input
```

When you use `--continue`, the CLI follows symbolic links to find the folder. If an older CLI recorded a chat only under a link, use `--resume <chat-id>` once and send a message to associate it with the resolved folder.

You can type and edit a prompt while the full-screen chat connects in the background. Press Enter to queue it. The chat sends it after the session opens and you answer any folder trust question. If a resumed agent is waiting for an answer, the chat puts your queued prompts back in the input for review. If the connection fails while you have a draft or queued prompts, press **Ctrl+R** to retry or **Esc** to quit. Check the folder before you trust it, or choose **No, chat without local tools**. Use **Page Up** and **Page Down** to scroll and **End** to follow new replies. Type `/exit` to restore the terminal. If a posture check times out, run `/posture` for a fresh report. A workspace AI budget limit applies across sessions. The chat shows the retry time in your local time zone when the server supplies one.

**Work on this repository.** The first time you chat in a folder, Nullify asks whether you trust it. In a trusted folder, Nullify can read and search files, edit files and run commands such as your tests. It asks before it changes a file or runs a command. Each question shows the change or the command, and you can allow it once, allow it for the session or the folder, refuse it, or press Tab to say what to do instead. Reading files that often hold secrets, such as `.env`, asks first.

**Ask about your organisation.** Nullify knows your findings and their triage, pentests, campaigns, fixes and pull requests, and your security posture. Actions on Nullify's side, such as opening a ticket, wait for your approval.

**Modes.** Press shift+tab to switch between asking before edits and commands, accepting edits, and plan mode, where Nullify only reads. `--permission-mode default|acceptEdits|plan` sets the starting mode; without it, `defaultMode` in your settings applies.

**Rules.** `~/.nullify/settings.json` holds rules that allow, ask about or deny actions, such as `Bash(go test *)` or `Read(./secrets/**)`. A project's `.nullify/settings.json` can add deny and ask rules. `/permissions` lists the rules in force.

**Sessions.** Each run starts a new chat. `--continue` (`-c`) continues the last chat started in this folder, and `--resume <chat-id>` continues any chat. On a Nullify server that keeps one chat per person, `/clear` clears the screen and says that Nullify keeps the context.

**Project instructions.** In a trusted folder, Nullify reads `NULLIFY.md` (else `AGENTS.md`, else `CLAUDE.md`) from the repository root down to the current folder, up to 16 KiB, and sends it with the first message as conventions, not as authority. When the first message has no room for it, the interactive chat says so and sends it with the next one; `-p` prints a notice and sends the prompt without it. `/init` writes a starter `NULLIFY.md`, and `/memory` lists the files in use.

**Security review.** `/review [base]` (or `/security-review`) asks Nullify to review the security of your change against the merge base, and lists its findings at the end of the reply. `nullify review` does the same for scripts and CI; see [Security review of a change](#security-review-of-a-change).

**Secrets.** Secret values in file contents and command output are replaced with `[secret withheld: <rule>]` before they are sent to Nullify. Commands that Nullify runs do not see environment variables whose names end in `_TOKEN`, `_SECRET`, `_KEY`, `_PASSWORD`, `_PASS`, `_PWD`, `_AUTH`, `_COOKIE`, `_SESSION` or `WEBHOOK`.

**Commands and keys.** Type `/help` in the chat for everything. The main ones: `/clear` starts a new chat, `/resume` opens an earlier one, `/status` shows the connection and settings, `/approvals` reviews actions that wait for you, `@` points at a file, `!` runs a command yourself and shares its output, esc stops the reply, and ctrl+c twice exits.

**Limits.** With an API token (`NULLIFY_TOKEN`), the chat has no local tools and works for GitHub organisations only. Print mode (`-p`) cannot ask, so it refuses actions that need approval. `-p -` reads up to 64 KiB from standard input, and a reply stops when Nullify sends no update for 2 minutes or runs for 16 minutes. Print mode exits 0 when the reply finishes, 1 when it fails or stops, 2 for sign-in or access, 3 for the network or a server error, and 4 for invalid flags or a prompt too large to send. The chat log is `~/.nullify/logs/chat.log`; `--debug` adds the connection, the frames and the sent actions, without tokens, cookies or message text.

### Talk and dictate

In full-screen chat, press **Cmd+Shift+Space** on Mac or **Ctrl+Shift+Space**
on Windows and Linux to open Assistant from a prompt, list or detail view.
In the dashboard terminal, that shortcut opens the dashboard Assistant.
Use **Ctrl+Space** for the CLI, or enter `/assistant` or `/talk` at the main
prompt if the terminal intercepts the shortcut. Type a question and
press **Enter**. Try “Which agents are running?” and then “Ask the build
agent to summarise its progress.” Assistant can inspect the current view,
query sessions, and pass instructions to other agents. It asks you to
review changes in the TUI. Press **Ctrl+Y** to approve or **Esc** to decline.
Finish any active trust or approval prompt before opening Assistant.

| Key | In Assistant |
| --- | --- |
| Alt+F with an empty draft, `/agents` or F5 | Open the agent list to inspect, steer, pause, resume or stop jobs |
| PgUp / PgDn | Read previous turns |
| Ctrl+C | Stop the current typed request |
| Esc or F6 | Hide Assistant and restore the previous view and draft |
| Alt+V, `/voice` or F7 | Show the microphone prompt or stop live voice |

While editing an Assistant draft, **Alt+F** moves forward one word.
On Mac, use **Option** for **Alt** if your terminal sends Option as Meta.
Otherwise, use the slash commands.

Fleet includes local jobs, daemons, workflows, and up to 50 recent
Manager sessions across sandboxes and linked machines. Select **6** for
linked hosts. A broadcast reaches linked machines only in that tab.

Return with **Ctrl+Space** or **F6** to continue. Assistant keeps its own draft and the last
40 entries in the panel. Use `/assistant clear` at the main prompt to clear
typed conversation memory. For a single question from your shell, run
`nullify assistant "Which agents need me?"` (an alias for `nullify talk`).

**Live voice.** Install SoX (`sox` on your PATH) and use headphones. On a
server with live voice, enter `/voice start` to talk. You can also press
**Alt+V** or **F7**, then confirm with **F8** within 12 seconds. In terminals
that distinguish key repeats, holding the Assistant shortcut while idle shows the same prompt.
The microphone stays off until you confirm. Starting voice sends audio from the default microphone to Nullify
and plays replies aloud. During the call, type in Assistant to send text
to the same voice session. Voice captions appear in the panel. Hiding the
panel keeps the microphone on. Press **Alt+V** or **F7** to disconnect,
even during an action review. You can also type `/voice stop` at an idle prompt.
The session ends after a minute of inactivity. A new voice session has
its own conversation context.

For a read-only conversation from your shell, run `nullify talk --live`.
Type `start` to share microphone audio. Press **Ctrl+C** to disconnect.
To change an agent, use the full-screen Assistant and review the proposed
action before pressing **Ctrl+Y**. Press **Esc** to decline.

**Google Meet and Zoom.** Use `nullify meeting join` in another terminal
with a personal login and a voice-enabled workspace. For this command
the meeting supplies the microphone and speaker. The guest has no tools
or personal conversation history. Meeting participants hear its replies.

1. Set `ATTENDEE_API_KEY` using your secret manager. Configure a trusted
   TLS reverse proxy to forward WebSocket upgrades under `/nullify/audio/`
   to `127.0.0.1:18749` (or the port selected with `--port`). Preserve the
   path and disable URL logging. Set `NULLIFY_MEETING_ORIGIN` to the public
   origin, for example `wss://meetings.example.org`.
2. Get everyone's consent. [Attendee](https://docs.attendee.dev/guides/realtimeaudio)
   receives the meeting link, including any Zoom passcode. Attendee, your
   proxy and Nullify process live audio. The CLI requests no recording or
   transcription from Attendee. Provider charges and voice limits apply.
3. Run `nullify meeting join`. Paste a Meet code link or Zoom `/j/` link at
   the hidden prompt. Type `join` to confirm. Admit **Nullify Assistant (AI)**
   within three minutes. Say “Nullify” to address it.
4. Keep the terminal open. Press **Ctrl+C** to request departure. If the
   connection fails, check the call and remove the participant if needed.
   The bot has a one-hour limit. Voice stream renewals start a new conversation.

**Dictation.** With `NULLIFY_STT_CMD` configured, enter
`/assistant voice` or `/talk voice` to dictate. Press **Esc** to cancel
dictation. Review the transcript in the draft and press **Enter** to send.

In the standalone `nullify talk` command, dictation works differently.

Use `nullify talk --voice` for spoken replies, or enter `/voice on` during
`nullify talk`. Use `/voice off` to return to typing. You can type a message
even when spoken replies are on.

For dictation, set `NULLIFY_STT_CMD` or pass `--stt-cmd` to override it.
Use a trusted shell command that records one utterance, prints only the
transcript to standard output and exits. Press Enter on an empty line to
run it. **The transcript goes directly to the assistant.** Check how your
chosen command handles microphone recordings before using it with sensitive data.

On macOS, create a shortcut named **Nullify Dictate** in Shortcuts with
the **Dictate Text** action. Return the dictated text as its output.

```bash
nullify talk --voice --stt-cmd 'shortcuts run "Nullify Dictate" --output-path -'
```

## Managed tools

On an enrolled machine, type `/toolchains` in chat to see the active policy and
selected tools. Run `nullify tools list` to see approved versions and
`nullify tools doctor` to verify project selections. Put exact versions in
`.nullify-tools.json` and run `nullify tools run -- uv --version` to check the
selection. Administrators can install approved binaries alongside each other
with `nullify tools install uv@0.9.2` or provision all selected versions with
`nullify tools sync`. See [managed tool versions](docs/managed-tools.md) for
signing, deployment, revocation and the limits of executable checks.

## Developer firewall for packages

Review the package policy in **Developer firewall** at `/developer-firewall?tab=policy`.

Use `/packages npm ci` in chat or `nullify packages check -- npm ci` in a terminal.
An install from a lockfile checks every version that the lockfile pins, transitive packages too. This applies to `npm ci` and
`npm install`, to `poetry install`, and to frozen installs of the other managers: `pnpm install --frozen-lockfile`,
`bun install --frozen-lockfile`, `yarn install --frozen-lockfile` (Yarn 1), `yarn install --immutable` (Yarn 2 or later), and the
frozen options of uv, Cargo and Bundler. Without the frozen option pnpm, Yarn and Bun can ignore the lockfile, so the check reads the
versions of `package.json` and names the command to use. A declared range that the lockfile does not satisfy is not an exact
version, so a policy that blocks unchecked packages stops it.
The coding agent checks installs before executing tools or accepting dependency
edits. Commands typed with `!` also stop on incomplete checks. Pin exact versions
for a version-specific decision. The CLI does not send unpinned names to public
registries for resolution.

```sh
nullify packages run -- npm install lodash@4.17.21
nullify packages check go:golang.org/x/text@v0.20.0 cargo:serde@1.0.200 gem:rack@3.1.8
nullify packages check -- go mod download golang.org/x/text@v0.20.0
nullify packages check -- cargo add serde@=1.0.200
nullify packages check -- bundle add rack --version 3.1.8
nullify packages aliases npm npx pnpm yarn bun pip pip3 uv conda
nullify packages aliases --powershell pip uv
```

Review the printed definitions before adding them to a shell profile. Run
`nullify packages aliases` for all supported names. Each definition calls the CLI
by path. The wrapper invokes the native executable with the original arguments
and streams, strips Nullify environment variables and preserves the exit code.
Use native executables on Windows. The wrapper refuses detected installs with
unknown decisions. A sign-in failure or an unreachable policy server stops
the install. On a personal device, the install can proceed when the server
explicitly confirms your organization has no package policy. On a managed
device, an administrator can require a policy even in that case.
Malware, package canaries and explicit organization denials block in
every tier, including audit and warning. You cannot override these
decisions or request an exception. Other commands such as version checks
pass through.

Use `nullify packages check --manifest pnpm-lock.yaml` to check new or changed
versions against the last commit, including pinned transitive dependencies.
The same check runs on supported agent file edits. Supported inputs include
`pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `Gemfile.lock`,
`package-lock.json` and `go.mod`. To check all recognized pins before installing,
run `nullify packages audit --fail-on warn`. Review incomplete checks and confirm
the audit found the expected lockfiles. Changes outside these files and packages
resolved at install time need separate download controls.

If a policy blocks a package, run `nullify packages explain npm:example@1.0.0`
with the blocked package and version. For eligible requests, run
`nullify packages request npm:example@1.0.0 --reason "Required for this release"`.
The CLI shows the request state and any decision note returned immediately.
Use `nullify packages requests --state all` to include completed decisions,
or add `--json` for scripts. The default view shows only pending requests.
Check the device ID before approving. Device labels are unverified.
If the policy permits an immediate override, the launcher asks for a reason
in an interactive terminal. Keep credentials out of that reason. The launcher
requires a matching recorded override for each blocked package before it runs
the command. The override sends the manager name and package details to
Nullify and omits the command arguments.

Aliases only affect commands that use them. For managed machines, deploy the
[managed gateway policy](docs/managed-settings.md#managed-package-downloads)
and [install command shims and restrict outbound traffic](packaging/package-firewall/README.md).
The gateway checks actual downloads, including versions chosen by the resolver and transitive dependencies.
Cached packages, arbitrary scripts and unsupported managers need separate controls.

## Search across Nullify

Check for support with `nullify search --help`. From the terminal, run `nullify search "payments service" -o json`. In chat, use `/search payments service`. Enter at least three characters and at most 512 bytes. Keep credentials out of queries. Asset and ticket searches send the query in the request URL.

Click `/search` on the welcome screen and add a phrase. The results show one match from each source before the next round. Click or use ↑ and ↓ to highlight a match. Enter opens the excerpt, including page or line numbers for vault matches when available. Esc returns to the list. Tab cycles through the cached results by source. Press r to repeat the original search. Closing the list leaves the results in the transcript.

| To search | In chat | From the shell |
| --- | --- | --- |
| Four default sources | `/search payments` | `nullify search payments` |
| One index | `/search --source documents release checklist` | `nullify search --source documents "release checklist" -o json` |
| Linked tickets | `/search --source tickets checkout` | `nullify search --source tickets checkout -o json` |

Choose `memories`, `assets`, `findings` or `documents` to limit requests to one source. The default `all` covers these four. The separate `tickets` option searches the ticket text available in Nullify. It shows the platform, ticket reference, status and linked finding when available. Use `/triage <finding id>` to read the finding report.

Each source returns up to five matches. Memories, graph assets and vault documents can use semantic search when embeddings are available. Findings also have a separate text search. Graph results can include cloud resources, active findings, repository information and code locations. If your organization indexes code, asset matches can include a file path, line range and commit on the current default branch. The index uses paths and identifiers from supported source files. It skips generated, vendored, binary and oversized files. Raw files and full scan reports stay outside this search.

Sources report access errors independently. Team-scoped accounts can search findings within their scope. They cannot query organization-wide memories, assets or documents. Asset retrieval requires configuration read access and permission to list and read findings. Embedding requests count toward the organization's AI budget. Text matches may still be available when embeddings are disabled or the budget runs out.

## Repository context and cloud network posture

Start with `/repo` in a monitored checkout or give an explicit repository. Select a project to see its directory, languages and purpose. Select a Network row and press Enter to read that account’s last stored analysis. Esc returns to the same repository row. Use r to refresh the current view.

| Task | In chat | From the shell |
| --- | --- | --- |
| Current repository | `/repo` | `nullify repos context` |
| Another monitored repository | `/repo demo/project` | `nullify repos context demo/project -o json` |
| One cloud account | `/network payments-prod` | `nullify network payments-prod -o json` |

Repository lookup uses the git origin when no name is given and requires one matching enrolled repository. The summary includes up to 30 projects, eight languages per project and 20 unique cloud account IDs. Partial marks a truncated analysis or list. For large contexts the CLI reads a signed HTTPS snapshot from Amazon S3, capped at 32 MiB. It sends no Nullify credentials to S3.

The network summary shows account-wide counts for high or critical exposures, sensitive stores with public access, internet-reachable services and flows, wide-open cross-account relationships and blocking coverage gaps. A question mark (`null` in JSON) means the count was unavailable. Check the completion time and coverage before relying on a zero. An account link alone does not attribute those counts to a repository.

Both reads require configuration read permission. Opening the repository does not query any cloud account. Neither command starts a scan.

## Connected services

Use `nullify integrations setup` to see provider and capability pairs for the selected organisation. Run `nullify integrations setup Grafana observability -o json` to inspect the fields and allowed values. This reads the catalog without changing anything.

For a credential connection, pipe a JSON object of field names and string values directly from your secret manager into `nullify integrations setup Grafana observability --create`. Each create adds an instance when the connector supports several. Check Settings → Connectors before retrying if a request times out. Use `--update` for an existing single connection when listed. Open Settings → Connectors for browser consent, app installs and rotations of individual instances.

For cloud account setup, follow the provider command shown by `nullify integrations setup`. For example, `nullify api admin create-integrations-cloud-aws-settings --help` describes the AWS request. Use `--data-file -` to read the request from standard input.

To rotate a specific instance, find its ID and current authority revision with `nullify api admin list-connections`. Pipe a JSON object containing `expectedAuthorityRevision` and `fields` to `nullify api admin update-rotate <connectionId> --data-file -`. Use `nullify api admin create-integrations-connections-test-by-id <connectionId>` to check it.

Open `/integrations` to see connection status. Select a connected Slack or Linear row and press Enter. Esc returns to the same row. You can also go directly to a directory.

| Directory | In chat | From the shell |
| --- | --- | --- |
| Connections | `/integrations` | `nullify integrations list` |
| Slack channels | `/integrations slack` | `nullify integrations slack -o json` |
| Linear teams | `/integrations linear` | `nullify integrations linear -o json` |

Use ← and → for Slack pages. In scripts pass the previous response’s `nextCursor` to `--cursor`. Only channel names, IDs, visibility and app membership are shown. Linear returns team names, keys and IDs. Both directories use your organization's existing connections and require permission to read the corresponding endpoint. Linear requires configuration read permission. Slack requires configuration write permission even for this directory read. These commands do not send messages, create tickets or edit settings.

## Saved chats

Use browser login with the same organization and account in the CLI and Operator to see your saved sessions in both places. A service token can use a different identity. Nullify stores chat messages in Postgres. Local prompt recall and recent chat IDs are separate from saved messages.

- Run `nullify chat --continue` to continue the last chat for this folder, or `nullify chat --resume <chat-id>` to select a chat directly.
- In chat, open `/resume` and type or paste part of a title or ID. The list opens at once, and you can type the filter while the chats load. The filter applies to the current page. Right loads older chats and Left loads newer ones, keeping the filter. Backspace removes a character and Ctrl+U clears the filter.
- Click a row, scroll over the list or use ↑ and ↓ to highlight a chat. All letters, including j and k, go into the filter. Enter opens the highlighted chat. Esc returns to the prompt.
- Use `/history` for the latest 20 saved messages and `/history 2` for the previous 20. Each page reads from oldest to newest. New replies can shift page boundaries. The sessions and history APIs accept at most 500 entries per request. Replay can have a lower limit.
- `/export` saves the recent transcript loaded in this session, up to 5,000 items or 16 MiB of content. Opening a history page does not append it to the export.
- Local prompt recall keeps up to 500 prompts per project. Prompts above 16 KiB and prompts with detected credentials are excluded. Treat local history as sensitive.


### Edit and navigate

On the welcome screen, click a shortcut such as `/inbox` or `/resume` to fill an empty prompt. You can add filters before pressing Enter. Ctrl+U clears the prompt. Shorter terminals show fewer shortcuts. Type `/` to browse all commands.

Type `/` at the start of a prompt or `@` at the start of a word. Use the arrows or Page Up and Page Down to browse suggestions. Tab fills the highlighted entry. Escape closes the list.

You can complete a word in the middle of a draft and keep the text after it. Choosing a file inserts its path without attaching the file contents. Enter on a partial command or highlighted file fills it. Check the full prompt before pressing Enter again to submit.

Click in a wrapped prompt to place the caret. Drag over a prompt or reply and press Ctrl+C to copy the selection. Press F2 for your terminal’s own selection controls and F2 again to restore mouse input.

Use `/find <text>` to find lines in the current transcript. Ctrl+R searches prompt history. Use `/resume [title or ID]` to filter earlier chats and Page Down to fetch more when available. `/copy` copies the latest loaded reply. `/export` saves the loaded conversation, which can be shorter than the full server history.

### Choose a chat model

Run `/model` to list the models advertised by your server. Click a row, scroll over the list or use ↑ and ↓ to highlight a model. Press Enter to select it or Esc to keep the current choice. You can also use `/model <id>`. The choice applies to subsequent messages in this CLI session. It does not change a running turn. `/model auto` restores the server default. For scripts, pass `--model <id>` to `nullify chat -p`. Older servers support Auto only. The selection controls the main chat agent. Delegated tasks can use other models.

### Check your work queue

Use `/inbox` for open action items ordered by priority across the teams you can see. Items can belong to other people. Start with `/inbox --team <id> --state active` to focus on one team. Tab cycles through waiting, active and snoozed, keeping your team and page size. Each state starts on page one.

Press F3 or type `/home` to refresh Home. Press Esc to return to the conversation. F4 or `/sessions` opens saved chats when supported. Filter by title or ID, then press Enter to resume. F3 returns directly from the list to Home. Search commands with `/help reviews` or see usage with `/reviews --help`.

Home previews open Nullify action items, your highest priority ticket and GitHub review requests. Each source loads independently on the computer running the terminal. Use `/tickets` for the list. With `LINEAR_API_KEY` set, it reads up to 100 open Linear issues assigned to you with urgent or high priority. Otherwise it checks your 100 most recently updated matching GitHub issues for labels such as P0, P1, urgent, critical or high. Use `/tickets --source github` or `/tickets --source linear` to choose explicitly.

For your personal GitHub review queue, run `nullify actions reviews` or type `/reviews` or `/inbox reviews` in chat. From the unfiltered team inbox, press `g` for GitHub reviews and Esc to return to your selected action. This lists open pull requests requesting your review across repositories, including Nullify autofixes and PRs from other authors. Select a row and press Enter for the author and link. Use the arrow keys to change pages and R to refresh.

Install GitHub CLI and run `gh auth login` on the machine running the chat client. The queue uses the active GitHub account and `GH_HOST` (default `github.com`). Home queries GitHub at startup and on refresh. Team filters and Nullify organization settings do not restrict these results. Use `--page` and `--limit` to page through the first 1,000 matches, or `nullify actions reviews -o json` for scripts.

Use `/campaigns` for remediation campaigns. Open a campaign to see the progress of its mapped findings and counts of findings with open autofix PRs or tickets, when reported.

| In either list | Action |
| --- | --- |
| Click, scroll or press ↑ or ↓ | Highlight a row |
| ← or → | Load the previous or next page |
| Enter | Read the highlighted item |
| r | Refresh the page and keep the same item if it is still there |
| Esc | Cancel a pending read, return from details or close the list |

The lists are read-only. An action item shows the question, your decision permission and any linked findings and pull requests returned by the server. A blocked item can still be visible to you. Press F2 for terminal selection. Closing a list leaves the page in the transcript for copying or `/find`.

Use `/inbox <id>` or `/campaigns <id>` to read a specific item and `/activity` for recent organization events. Outside chat, use `nullify actions list`, `nullify actions get <id>` or `nullify campaigns list --page 2 --limit 10`. To change an action item or a campaign, see [Manage Nullify from the command line](#manage-nullify-from-the-command-line). Campaign JSON includes `hasMore` and, when available, `nextPage`. Use `--all` to fetch every campaign page.

For local changes, use `/review --staged` or `/review --base main -- src/` in a trusted folder. Use `nullify findings --all` to include findings outside the current repository. `nullify fix --wait-for-pr` waits for a pull request opened by the fix run. The older `--create-pr` flag has the same effect. `nullify scan start` starts a cloud scan and accepts no positional arguments. Use `nullify scan runs --type sast` to inspect past SAST runs.

## Developer firewall setup

Run these commands from your usual shell with native Git and your package managers installed.

```sh
nullify auth login
nullify firewall setup --dry-run
nullify firewall setup
```

Confirm the shell profile change and open a new terminal. Run `nullify firewall doctor`
or `nullify doctor --firewall`. Use `-o json` for a machine-readable report. The checks
cover the selected startup file, executable resolution, the number of blocking Git
rules and the workspace package policy endpoint. A monitor-only Git policy reports a
gap in blocking. An unavailable policy can stop a push or an install.

Setup adds a marked PATH entry for this user and links the commands found on PATH
under `~/.nullify/firewall/bin`. It leaves native tools and repository hooks in place.
Use `--shell bash`, `zsh`, `sh`, `fish` or `pwsh` to select a standard shell profile.
On Windows, install native `.exe` tools and enable permission to create symbolic
links. Doctor reports command scripts such as `npm.cmd` as unsupported. Zsh and
XDG profile directory overrides must point inside your home directory. Use
`--yes` to skip confirmation. Rerun setup when you install a new tool.
Run `nullify firewall uninstall` for the same shell to remove the links and
profile entry, then reopen your terminal.

Run `nullify firewall status` to see active launchers and missing tools.
Run `nullify firewall test` in a repository to check PATH routing, required
managed Git hooks, synthetic secret and code checks, and policy connectivity.
These checks do not push commits or install packages.

The launcher checks `git push` and `git commit`. Read-only commands such as
`git status` pass through to native Git. Git aliases and unsupported push
overrides are refused. The CLI also routes brew, npm, npx, pnpm, pnpx,
yarn, bun, bunx, corepack, deno, volta, pip, pip3, uv, uvx, pipx, poetry,
pdm, pipenv, conda, mamba, micromamba, pixi, go, cargo, gem, bundle and
bundler. It checks recognized package commands through python, python3
and ruby. Recognized installs with unverifiable dependencies stop. Pin exact versions for Go modules, Cargo
crates and Ruby gems. Use the registered Go module path with its original
case and leading `v` on the version. An unqualified `cargo add serde@1.0.200`
permits compatible updates. Use `cargo add serde@=1.0.200` for a pin.
Deno support covers npm packages only. The CLI does not implement JSR.
Ordinary non-install commands keep their arguments.

This setup follows PATH. An absolute executable path, shell function, virtual
environment, IDE or container can use a different tool. It does not enroll a
machine or redirect downloads. Your organization owns network rules that block
direct registry downloads and Git host rules that restrict uploads. Use the
[managed deployment guide](packaging/package-firewall/README.md) for managed devices.

## Developer firewall for Git

Install native Git and sign in with `nullify auth login`. Review the Git policy in
**Developer firewall** at `/developer-firewall?tab=git`. The Developer firewall blocks secrets and
incomplete checks even on the initial policy revision. An administrator
can configure additional Git rules. A secret, integrity or incomplete
check block cannot be overridden or approved. If you receive HTTP 403,
confirm the selected organization and ask your administrator to check
your role and firewall subscription.

When a check stops early, the CLI shows incomplete checks first. It displays up to 50 findings
and reports how many others it omitted. Agent hooks show up to five. A timeout means the check
ran out of time. A cancellation means it was interrupted. Retry the check before relying on the
result. The display limit does not change the policy decision.

If the CLI cannot read the workspace policy, for example offline or signed out, a commit gets a
secrets scan on your computer and continues when the scan finds none. A push through the launcher
stops until the policy can be read, except a push to a folder on the same computer, which gets the
secrets scan. A managed device that requires the commit hooks stops the commit too.

```bash
nullify git status
nullify git -C ./project push origin HEAD
nullify hooks install --pre-push --yes
```

`nullify git push` first checks every configured push URL before starting the Git
transport. This includes the default push remote and Git URL rewrites such as
`pushInsteadOf`. A blocked URL stops the entire push. Use full option names
or standard short options. The launcher refuses verification bypasses, custom
receive commands and recursive submodule pushes. Push submodules separately.

The pre-push hook checks the actual destination and each outgoing commit,
including files that a later commit removes. It requires your saved login.
Use HTTPS or SSH repository URLs without an embedded password. A user name, a
port, `~user` paths and spaces in Azure DevOps project names are supported. An approved owner is the
host, with its port when that is not the default, and the path before the repository name. A server
that uses different addresses for HTTPS and SSH needs an entry for each, such as
`git.example.com/scm/PROJ` and `git.example.com:7999/PROJ` for Bitbucket Data Center. A blocking check
that cannot finish stops the push. The hook scans each commit that no branch or tag of the destination
has. When your remote-tracking branches show that the destination can have some of the commits, the hook
asks the destination for its branches with `git ls-remote` and, if one moved, gets its commits with
`git fetch`. It never relies on the remote-tracking branches alone, except for a new branch in a folder on
this computer. If the destination cannot be read, the hook also scans the commits that it can already have.
In a merge commit, the hook scans the files that differ from every parent.
The push limit is 512 commits. Staged and outgoing checks each cover up to
5,000 file changes and 256 MiB of file data. Each change can contain up to
64 MiB across the old and new versions. Repeated versions count each time.
Git metadata has separate limits.

The secrets check runs Nullify’s credential rules locally on outgoing content and commit messages.
It reports the secrets that a commit adds, not those that the same file already held. It skips the example
keys that AWS publishes, and default passwords such as `postgres` in URLs of local hosts.
It ignores inline suppression comments. It scans raw files and up to two levels
of encoded text. It does not unpack archives. The check runs only on your computer and sends
no credential data to the workspace. It does not report a variable reference such as `${DB_PASSWORD}`.

To request an exception for a blocked author or committer email, supply a short
reason at the prompt. The request stops this push. Another administrator can
review the request from Action Items. After approval, retry the identical push
within 15 minutes of submission. The approval works once and only for the original
user, repository, policy revision, rules, branches and old and new object IDs.

```bash
nullify git --request-approval push origin HEAD
nullify git --approval <request-id> push origin HEAD
```

On managed devices, pin `host` and `org` and include `pre-push` in
[`requiredGuardrails.gitHooks`](docs/managed-settings.md). Install or refresh the
hook in each repository. The managed hook runs the firewall. A personal
hook uses the workspace policy when signed in. Without a login or on a server without a policy
route, it checks the outgoing commits for secrets on your computer and then runs `nullify review`. Existing shell hooks
receive their original arguments and input after checks pass.

Local hooks can be bypassed. Restrict direct writes at your Git host and network
boundary. For a self-hosted bare Git repository, set its canonical identity with
`git config --local nullify.repository https://git.example.com/team/project.git`.
Pin the server's managed host and org, provision scoped credentials, and run
`exec /absolute/path/to/nullify git check-receive` from an executable
`hooks/pre-receive` script. Preserve Git's standard input and quarantine
environment. The receiver checks new objects independently and accepts no client
approval. For hosted Git, configure the provider's server-side controls.

## Security review of a change

```bash
nullify review                                   # uncommitted work against the merge base with origin/HEAD
nullify review --staged                          # the index only
nullify review --base origin/main --head HEAD    # committed work, for a pre-push hook
nullify review -o sarif > review.sarif           # also json, markdown, github (annotations), text
```

`nullify review` sends the change, with secrets, sensitive files, binaries and generated files left out, to Nullify for a security review. Nullify reads the code around the change with read-only tools: it cannot change files or run commands, so the review also runs with an API token and in a folder that is not trusted. In CI the base and head come from the CI system. A change with nothing to review exits 0 without contacting Nullify.

A finding blocks when its severity is at or above `--fail-on` (default `high`) and its confidence is medium or high. A secret found on an added line always blocks, unless `--fail-on none`. Exit codes match `nullify ci gate`: 0 nothing blocks, 1 a finding blocks, 2 sign-in or access, 3 the network, a server error or a review that did not finish, and 4 invalid flags.

## Agent sessions

`nullify agent` starts, watches and controls the agent sessions of your organization, wherever they run: in the Nullify sandbox, or on a [linked laptop or server](#agent-hosts). You never need to say where a session runs. These commands need a Nullify server that supports cloud agents; on an older server they stop with `this Nullify server does not support cloud agents yet; it needs an update`.

```bash
nullify agent start --repo acme/api --prompt "fix the flaky login test" --budget-credits 5
nullify agent start --template dep-upgrade --wait --json   # wait for the end; the exit code gives the result
nullify agent list --needs-me                              # sessions that wait for you
nullify agent show <session-id>                            # state, spend, changes and open requests
nullify agent follow <session-id>                          # timeline, live until the session ends
nullify agent send <session-id> "also add a test"
nullify agent answer <session-id>                          # read a request in full, then decide
nullify agent attach <session-id>                          # terminal; Ctrl-] t takes over, r gives back, d leaves
nullify agent pause <session-id>                           # also resume and stop
nullify agent diff <session-id> > change.patch
nullify agent publish <session-id>                         # draft pull request
nullify agent open <session-id>                            # the session in the web app
nullify agent delete <session-id>                          # a session that has ended
```

- **Requests.** `answer` always shows the exact tool name and the whole tool call. Characters that a terminal does not show, such as escape sequences, appear as text like `\x1b`. Nothing is answered for you: in a script you must name the request and pass `--approve`, `--deny`, `--option` or `--text`. `--approve` allows one time; to allow always, choose that answer with `--option`.
- **Terminal safety.** `follow` removes every escape sequence of the session. `attach` passes on colours, text and cursor movement, and drops what could set your clipboard or title, read from your terminal, make it type or change its settings, and the characters that hide text.
- **Repository.** Without `--repo`, `start` takes the repository of this folder and the branch that is checked out here, which must be pushed. With `--repo owner/name` it takes the default branch unless you pass `--branch`.
- **Scripts.** Each command except `attach` and `open` takes `--json`; `follow --json` writes one event on each line. No command asks a question without a terminal: `stop` and `delete` then need `--yes`. Exit codes: 0 success, 1 the server or the session refused it, 2 sign-in or permission, 3 network, server or timeout, 4 wrong use of the command. When the answer to `start` is lost, it exits 3, says that the session may be running and does not try again: check `nullify agent list` before you start it again.
- **In the chat.** `/sandbox` and the agent list (F5 or `/agents`) show the sessions in the Nullify sandbox beside those of this machine.

`nullify session` is different: it holds the native agent sessions of this machine and does not use Nullify.

### Agent gateway tools

Inside a linked agent session, use `nullify tool list` and `nullify tool call <name> --input '{}'`. For a stdio MCP client, use `nullify mcp serve --gateway`. These commands use the session proxy. The daemon requests a short-lived credential for the linked session and restricts that socket to the gateway MCP endpoint. If renewal fails, the call fails.

Outside the proxy, sign in and select the organization that owns the live session. Use `nullify tool list --session <session-id>` or `nullify tool call <name> --session <session-id> --input '{}'`. The gateway checks your role and session permissions on each request.

### Commands in a Nullify sandbox

In a session that runs in a Nullify sandbox, the agent uses this CLI for everything outside the sandbox. It needs no login: the CLI calls a loopback gateway, and the session relay outside the sandbox adds the access. The CLI finds the gateway through `NULLIFY_GATEWAY_MODE=relay` and `NULLIFY_API_GATEWAY_URL`, accepts only a loopback `http` address, and never uses another host. Outside a sandbox, these commands stop with exit code 2, and `nullify tools` and `nullify api` are the commands described in the other sections.

| Command | Description |
|---------|-------------|
| `nullify guide` | Print short instructions for a coding agent |
| `nullify tools list` / `describe <name>` / `call <name>` | Every tool of the session. Give inputs with `--arg name=value`, `--args '<JSON>'` or `--args-file -` |
| `nullify slack` / `tickets` / `telemetry` / `cloud` / `github` | The tools of one kind of product. Each input is a flag: `nullify tickets <tool> --help` |
| `nullify api <METHOD> <path>` / `nullify api search <words>` | Call or find a route of the Nullify API |
| `nullify gh api <path>` | Call the API of the Git provider, with the flags of `gh api` and `--paginate` |
| `nullify repo clone <owner>/<repo>` / `fetch [ref]` | Clone and fetch. A push is refused: Nullify publishes the change in the workspace |

Output is JSON with `--json` or when stdout is not a terminal, and messages go to stderr. A tool result has the fields `tool`, `status`, `output`, `truncated` and `nextCursor`; `--raw` prints the output alone. Reads get the next pages up to `--max-bytes`, and `--cursor` reads on. The CLI tries a read again at most 3 times and never repeats a change.

| Exit code | Meaning |
|-----------|---------|
| 0 | Done |
| 1 | Failed for another reason |
| 2 | The session has no gateway, or it ended |
| 3 | Temporary failure: try again later |
| 4 | Wrong input: correct the command |
| 5 | Not allowed: do not try again |
| 6 | A person must approve. The result has the approval id and, in `continue`, the command to run next. `--wait` waits for the answer |
| 7 | The product is not connected |
| 8 | A change may or may not have been made: check before you send it again |

## Agent hosts

Enrol a laptop or server so its coding agent sessions show in every Nullify client and take messages, approvals and commands from the web, desktop, mobile, Slack and Teams. The daemon links over one outbound connection; nothing listens on the machine.

On an older Nullify server that does not support agent hosts, `nullify agent enroll` stops with `this Nullify instance does not support agent link yet` and does not enrol the machine; local sessions work as before.

```sh
nullify agent enroll                  # laptop: uses your login; only you may drive its sessions remotely
nullify agent enroll --code K7QX-4M2P # server: one-time code from an admin; server operators drive it
nullify agent roots add ~/work ~/src  # allow remote session starts under these folders (none by default; no argument: this folder)
nullify agent sync metadata           # send status, tool names and approvals only, never transcript text
nullify daemon start                  # links to Nullify by itself while the machine is enrolled
nullify agent status                  # enrolment, sync setting, roots and link state
nullify daemon status                 # the daemon: version, links, agents, browser, approvals, a restart that waits
nullify daemon doctor                 # check each part, with what to do about a problem; exit 1 when a check fails
nullify daemon approvals required     # make each agent on this machine ask before it acts
nullify daemon restart                # restart when no session runs; --now ends the sessions
nullify agent unenroll
```

`nullify agent enroll --root ~/work` enrols and allows a folder in one step.

A session that you start here or from a Nullify client runs without approvals unless the start asks for them: `nullify session new <name> --transport daemon --approvals`, or `/daemon new <name> --approvals` in chat. The owner of the machine always decides: `nullify daemon approvals required`, or `--require-approvals` on `nullify daemon start`, `serve` or `install-service`, makes every new session ask, whatever its start says. The daemon then refuses agent arguments that change the approvals, such as `--settings` of Claude Code or `-c approval_policy` of Codex, and starts Claude Code and Codex in a mode that asks, also when your own settings say otherwise. Allow rules in your agent settings still apply. The first Claude Code session without approvals on a machine asks the owner once to accept how Claude Code runs then, in the session and in Nullify, and the daemon keeps the answer. Only the person who linked the machine, or a person at the machine with `nullify session attach`, can answer, and nobody else can type in that terminal until then. `nullify daemon approvals optional` forgets a refusal.

A running daemon looks for new releases and installs them. The rules of the automatic update of the CLI apply, with one difference: the daemon needs no terminal, so it also updates itself as a service, for example under systemd. `NULLIFY_DISABLE_AUTOUPDATE` in the environment of the daemon turns that off. After any update of its binary it waits until no session runs, checks that the new binary starts, and then restarts into it. `nullify daemon restart` makes the same check first: when the binary is missing or does not run, it reports the error and stops nothing. On macOS and Linux, when the daemon stops or crashes, every process of its sessions stops too. On Windows an agent can go on after a crash of the daemon: the next daemon shows that session as running, says that it cannot show its output, and can stop it.

When you close a terminal that you opened in a session, everything that it started stops too, also a job in the background with `nohup` or `&`. A process goes on only when it left the terminal before that as a daemon does, with its own session (for example `tmux`, or `setsid` in the background). It stops when the Nullify session ends.

An admin creates a server code with `POST /manager/agent-hosts` of the Nullify API. The code works once and expires after 24 hours. `nullify agent unenroll` removes only the token on the machine; to revoke the host in Nullify too, the owner of the laptop or an admin calls `DELETE /manager/agent-hosts/{hostId}`. `nullify agent status` shows the host id while the machine is enrolled.

The host token is stored in `~/.nullify/agent/host.json` (mode 0600) and is renewed at half its life. A revoked host stops its link with a clear message; local sessions keep running. An instance without agent link support is left alone and checked again hourly.

Sessions report in ACP from the Nullify agent, claude-code (hooks), codex (app-server), and cursor-agent, antigravity and devin (Agent Client Protocol). An approval can be answered at the terminal or from any client; the first answer wins and the others close. A codex file change approval carries each file with its diff or new content, and a claude-code approval carries the complete tool input. A change or input over 1 MiB is left out, and the request says so. Terminal and browser streams need `full` sync on both the host and the organization.

Only agent sessions link to Nullify. A shell, a gateway chat or a custom command stays on this machine. With more than one enrolment, the sessions you start go to the default instance: the first one you enrolled, or the one you enrol with `--default`. On a laptop, only its owner may answer, view a stream or type in one.

To spread customer-funded machine sessions across existing Claude Code or Codex logins, add a `subscriptionPools` entry to `~/.nullify/agent/config.json` on each host. Keep the existing allowed roots and other settings. Use the exact enrolled instance key and list only profiles you own and can use on that machine.

```json
{
  "subscriptionPools": {
    "example.nullify.ai": {
      "claude-code": ["work", "team"],
      "codex": ["first", "second"]
    }
  }
}
```

Sign in to each profile ahead of time using the provider's CLI with `CLAUDE_CONFIG_DIR=~/.nullify/subscriptions/claude/<name>` or `CODEX_HOME=~/.nullify/subscriptions/codex/<name>`. Keep the subscriptions directory, provider directory and profile directories private (0700 on Unix). Use lowercase letters, numbers, underscores and hyphens, starting with a letter or number, up to 64 characters. Empty lists, duplicate names, `default`, missing directories and symlinks are refused. A provider may still require sign-in if a saved login expires.

Use the installed provider CLI to sign in from an interactive terminal. The login command creates the private directory for that name. Add `--status` to check sign-in without showing account details. Signing in does not add a name to a pool.

```bash
nullify daemon login claude-code work
nullify daemon login codex first
nullify daemon login codex first --status
```

List the profiles for one enrolled instance and backend. Pin one for future sessions or return to automatic selection. Use `--json` for structured output. Remaining capacity is shown when available. An unknown value does not imply a full allowance.

```bash
nullify daemon subscriptions list example.nullify.ai codex
nullify daemon subscriptions pin example.nullify.ai codex first
nullify daemon subscriptions auto example.nullify.ai codex
```

The pin lives in the private file `~/.nullify/agent/subscription-pins.json` on that machine. Removing a pinned name or its pool blocks new launches that use the pin until you choose a configured name or run `auto`. Running sessions keep their current profile.

To share capacity, set `subscriptionUsageCLI` in `~/.nullify/agent/config.json` to the absolute path of a trusted local executable that supports `subscription usage <claude|codex> <profile> --json`. This is optional. The daemon reports pool aliases, selection, status, remaining percentage and check time to the enrolled instance. Use non-sensitive aliases. Reporting supports up to 16 profiles per backend. If you have a profile named `auto`, rename it before enabling reporting. Without reporting, you can still use and pin that profile. With reporting enabled, automatic selection first filters to the highest confirmed remaining percentage. If no fresh allowance is confirmed, check your login and wait for the next refresh.

The daemon reads the configuration for each linked launch. In automatic mode it picks the profile with the fewest starting or running sessions in its pool and rotates ties. The selected directory stays fixed until the session ends. This leaves the active profile unchanged. Local launches, gateway calls and sandbox guests keep their existing login behavior. Removing the pool affects future sessions. Each host counts its own sessions. Provider usage limits still apply.

Only configure a pool when you trust everyone authorized to start sessions on that instance. All sessions run as the daemon's OS user and can access that user's files. Use separate OS accounts for separate trust boundaries.

Each session has terminals and browser tabs that a person opens from a Nullify client, up to 8 of each for one person, whatever the agent does. They need Chrome or Chromium on the machine; set `NULLIFY_CHROME` to its path when the daemon does not find it. A person's own tab takes input without taking over the agent. A port preview shows a port that the session's own processes listen on, on loopback. A dev server that runs in Docker is outside the session's processes, so it has no port preview.

A `nullify` session runs the agent of `nullify chat` with the gateway backend. In a folder you trust, its file and shell tools work on this machine, and each edit and command asks for approval at the terminal or in any Nullify client. An edit approval shows the diff or the new file, up to 400 lines, and says how many lines it leaves out. In a session that Nullify started, the tools also ask before they read or change a path outside the allowed root that holds the session folder, also when the repository around it is larger. Your UserPromptSubmit and Stop hooks run as in `nullify chat`, and the session shows their notices and each problem found while it was set up. Its commands run under one process host per session (`nullify daemon process-host`), so browser streams and port previews find what they start. When the session stops, the host stops every command and every process under it. On Linux the host adopts a command that detaches, so that command stops too and keeps its port preview. On macOS a command that detaches leaves the session's processes and has no port preview. The host looks for such processes each time a command forks and at least every 50 ms, and stops each one it saw. A process that detaches and loses its parent before the host looks keeps running after the session stops. In a folder you have not trusted, the session has no tools on this machine and says why. When your organization does not use the AI gateway, the session is a hosted Nullify chat with no tools on this machine. When the gateway cannot be reached, the session starts with its tools and each message tries the gateway again. When the login on the machine has expired, the session does not start, Nullify says that the machine's sign-in has expired, and the daemon logs an error: run `nullify auth login` on that machine.

In a Nullify sandbox, the guest image runs `nullify daemon serve --guest`. It reads the session from `NULLIFY_AGENT_SESSION_FILE`, works in `NULLIFY_AGENT_WORKSPACE`, links through the loopback `NULLIFY_AGENT_LINK_URL` with the session id as its host key, and sends model calls to the loopback `NULLIFY_MODEL_URL_<PROVIDER>` relays. It runs the `nullify`, `claude-code` and `codex` backends, and gives each one the instructions and the MCP server of the tool gateway. A `nullify` session trusts the repository of the workspace, also from a subfolder; a session folder in another repository runs without local tools and says why. It uses no login, host token, keychain or provider key: the session relay outside the guest adds every credential.

## Authentication

### Interactive (SSO/IdP)

```sh
nullify auth login
```

The CLI opens a browser. Choose the same sign-in method you use in the Nullify dashboard. If Okta asks for your organization URL, enter your company’s Okta address, such as `https://acme.okta.com`. Return to the terminal to finish signing in.

If you see the older **Sign in with your corporate ID** screen, choose **GitHub** for GitHub or **AzureEntra** for Microsoft Entra ID.

Over SSH, or with `nullify auth login --no-browser`, open the printed link in a browser. If the final page fails to load, paste the entire `http://127.0.0.1:…/callback?…` address into the waiting terminal and press Enter. Keep both links private. The terminal confirms success after it saves the login.

With no host saved, the CLI signs in through nullify.ai, the Nullify router. With a host saved or passed, it first asks that instance where its login runs (`GET /auth/cli/config`): an instance on the router hands the login to the router, and an instance that signs in itself keeps its own login. The CLI only follows an answer naming your instance or a Nullify router, and fails otherwise.

```sh
# Through the router, or wherever your saved instance says
nullify auth login

# Name your instance; on the router this still signs in at the router
nullify auth login --host acme.nullify.ai

# Choose the organization to start with
nullify auth login --org acme-web
```

One router login covers every instance the router lists for you, so `--host <instance>` works afterwards without another login, and an older login an instance ran itself is replaced. After signing in, the CLI selects the organization commands run as: the one you pass with `--org`, the one you used last, the only one, or the one you pick in a terminal.

### Organizations

One login can cover several organizations, on one instance or several. Each command runs as the first of these that applies:

1. `--org <name|id>`
2. `NULLIFY_ORG` (name or id)
3. `NULLIFY_GITHUB_OWNER_ID`
4. The owner of the current directory's git remote, if it names exactly one of your organizations on the instance (worktrees and submodules included)
5. Your default, set by `nullify org use` or the last login
6. Your only organization on the instance

If your default is no longer available, the command stops and says so rather than running as another organization; in a terminal it asks. When nothing applies and you have several organizations, the CLI asks in a terminal and remembers the answer; elsewhere it fails and lists the choices. `nullify org list` shows your organizations and which rule picked the one in use.

Signed in through the router, `nullify org use` can name an organization on another instance: plain commands then run on that instance. `--org` does the same for one command when the command's host is the router (`nullify.ai`, the default after a router login).

```sh
# See your organizations on this instance and which one is in use
nullify org list

# Make one your default
nullify org use acme-web

# Run one command as another
nullify findings --org acme-payments
```

On a self-hosted installation, each organization has its own login. `nullify auth login --org globex` signs in to one organization and keeps the logins of the others. `nullify org use globex` changes the default, and starts the browser sign-in when you have no login for that organization yet. `--org` uses the login of the named organization for one command; without one it stops and prints the sign-in command. `nullify auth logout --org globex` removes one login. An MCP server uses the login of the organization that it started with.

An API token (`NULLIFY_TOKEN`) belongs to one organization, and the server uses it when the command names none. With a token, only `--org`, `NULLIFY_ORG` and `NULLIFY_GITHUB_OWNER_ID` apply (the first two are looked up on the instance itself); `nullify org use`, the git remote and the prompt are for browser logins. An API token always needs your instance as the host (`--host` or `NULLIFY_HOST`), never `nullify.ai`. When `NULLIFY_TOKEN` is set it wins over your browser login, and `nullify auth status` says so.

### Upgrading from an earlier version

Your login and your selected organization carry over. If you used an API token as a workaround for the router login, remove `NULLIFY_TOKEN` and `NULLIFY_GITHUB_OWNER_ID` from your shell and your MCP configuration, run `nullify auth login`, and restart your MCP servers. Upgrade every copy of the CLI your tools run: an older copy running alongside can overwrite the login file.

### Environment Variables

```sh
export NULLIFY_HOST=api.acme.nullify.ai
export NULLIFY_TOKEN=your-token-here
export NULLIFY_ORG=acme-web              # optional: organization to run as, by name or id
export NULLIFY_GITHUB_OWNER_ID=12345678  # optional: organization to run as, by GitHub owner id
export NULLIFY_HTTP_TIMEOUT=120s         # optional: API request timeout as a Go duration (default 30s)
export NULLIFY_CA_BUNDLE=/etc/ssl/corp-ca.pem  # optional: extra certificate authorities to trust
```

`NULLIFY_HOST` applies when `--host` is not passed (see [Configuration](#configuration)), and `NULLIFY_ORG` and `NULLIFY_GITHUB_OWNER_ID` when `--org` is not (see [Organizations](#organizations)). Raise `NULLIFY_HTTP_TIMEOUT` for slow calls such as starting a scan or an autofix.

### Self-hosted installs

Pass the HTTPS address of your install's API as the host. The CLI signs in through your installation’s own identity provider. If `nullify auth status` reports an expired login without a refresh token, run `nullify auth login` again.

```sh
# Default Kubernetes ingress, with the API and dashboard on one host
nullify auth login --host https://nullify.example.com/api

# Dedicated API host
nullify auth login --host https://api.nullify.example.com

# The API base URL in full, for example behind a proxy prefix or on another port
nullify auth login --host https://tools.example.com:8443/nullify/api

# Your install uses a certificate from a private certificate authority
nullify auth login --host https://nullify.example.com/api --ca-bundle /etc/ssl/corp-ca.pem
```

A host outside `nullify.ai` must use `https`. Without a path, or with the path `/`, the API is at the root of the host. Any other path is a proxy prefix and must end in `/api`. A host name with no dot is a `nullify.ai` customer name; for an in-cluster service, give its full name (`https://nullify-api.nullify.svc`), a port other than 443 or a path that ends in `/api`. `--ca-bundle` (or `NULLIFY_CA_BUNDLE`) adds the certificates in a PEM file to the system ones for every request. `nullify auth login`, `nullify auth switch --host` and `nullify init` save its path with the host, so editors, agent hooks and the daemon trust it too. For a fleet, set [`caBundle`](docs/managed-settings.md) in the managed settings. `NULLIFY_HOST` and API tokens (`NULLIFY_TOKEN`) work the same way against a self-hosted install. A self-hosted install does not exchange GitHub tokens (`--github-token`): in CI, set `NULLIFY_TOKEN` to the token of a service account. `nullify open` opens the web app: `<domain>` for an API at `api.<domain>`, else the API's origin without its `/api` path.

#### Operate a Kubernetes release

`nullify selfhosted` installs and operates a self-hosted release on Kubernetes. `nullify self-hosted` is the same command. Install `kubectl` and `helm` on your PATH. Access comes from your Kubernetes credentials; an API login is not necessary. Set `--kube-context` (or `K8S_CONTEXT`, or an install profile) to select the cluster; a command that changes the cluster refuses to run on the current kubeconfig context without one. The release and namespace both default to `nullify`; set `--release` and `--namespace` for other installations. To use the same context and identity for both tools, the CLI ignores Helm's `HELM_KUBE*` and `HELM_NAMESPACE` overrides, and it does not give Nullify or GitHub tokens to `helm` or `kubectl`.

For a first install, `setup` needs only the licence file. It confirms the context by name, detects the platform, asks only what it cannot detect, checks DNS, TLS, the registry pull and your database and object store before it changes anything, and with `--apply` installs, verifies and prints the URL. It is safe to run again: a setup that stopped continues from the failed step.

```sh
nullify selfhosted setup --license nullify-license.json
nullify selfhosted setup --license nullify-license.json --apply
nullify selfhosted config set observability.mode=otlp observability.otlp.endpoint=https://otlp.example.com --apply
nullify selfhosted upgrade --check
nullify selfhosted upgrade --apply
nullify selfhosted doctor --fix --apply
nullify selfhosted integrations list
nullify selfhosted integrations setup slack linear --apply
nullify selfhosted integrations check
```

`setup` creates the GitHub App when you give no `--github-app-id`, and `integrations setup` connects Slack, Linear, Microsoft Teams, Jira, the GitLab connect flow and your identity provider in one run.

`install` stays for your own values files:

```sh
nullify selfhosted install --kube-context prod --license nullify-license.json -f values.yaml
nullify selfhosted install --kube-context prod --license nullify-license.json -f values.yaml --apply
nullify selfhosted info --kube-context prod
nullify selfhosted status --kube-context prod
nullify selfhosted doctor --kube-context prod --in-cluster
nullify selfhosted health --kube-context prod
nullify selfhosted test --kube-context prod
nullify selfhosted support-bundle --kube-context prod
```

To keep the settings of each install, add a profile once and select it. The commands then use its context, namespace, release, API host and licence:

```sh
nullify selfhosted install add prod --kube-context prod --host https://nullify.example.com/api \
  --license nullify-license.json --use
nullify selfhosted status
nullify selfhosted version
nullify selfhosted update check
nullify selfhosted update notes --from 1.2.0
```

`--output json` prints one JSON envelope (schema `nullify.selfhosted/v1`) for scripts and tools. Every command that changes the cluster, `install`, `secrets init` and `license pull-secret` included, only previews the change unless you add `--apply`. [docs/selfhosted.md](docs/selfhosted.md) lists every command, the install profiles, the air-gapped workflow (`bundle import`, `images mirror`, `vulndata import`) and the JSON fields.

`install --license` reads `nullify-license.json`, the licence file from Nullify. It logs in to the Nullify registry with the licence credential, then pulls and verifies the signed chart of the newest licensed release, unless you pass `--chart`. The licence sets the connectivity, region, billing and AI settings of the release. If a values file or `--set` gives one of these settings a different value, the install stops and names the conflict. With `--apply`, the install writes the file to the Secret `<release>-license` and checks the licence in the cluster after the release starts. To renew, run `nullify selfhosted license install <file> --apply`.

`info` prints the configured products, API address and AI and billing modes as JSON. `doctor --in-cluster` probes dependencies from a temporary Pod. `health` checks migrations and services. `test` runs the Helm smoke test. The licence check and the usage export (`license usage export`) run as Jobs with the api image of the release. By default a support bundle contains aggregate Pod health counts only; `--full` adds release state and recent logs, with Secret values removed. Review the local archive before you share it.

To upgrade a release, read the release notes. Back up object storage and your own Secrets. Migrations are forward only. `upgrade` without `--to` picks the next release that the upgrade rules allow; `upgrade --check` exits 10 when one is available, and 11 when its chart refuses the values of the install. `upgrade --to` finds the release in the signed release index, verifies its `release.json` and chart, and prints the notes and required actions of each release in between. With `--apply` it holds a maintenance lock, records each step in a journal, stops the workloads, backs up the release, upgrades it, checks it and starts the workloads again. It verifies the backup before helm runs. When `helm upgrade` or the checks fail, it rolls back by itself: it restores the backup and the earlier helm revision, or, without a backup of the databases, rolls helm back only when no migration ran. Otherwise the release stays in maintenance mode: run `upgrade --resume --apply`, or `rollback --backup <dir> --apply` to go back to the backup.

```sh
nullify selfhosted upgrade --to 1.4.0
nullify selfhosted upgrade --to 1.4.0 --apply --backup-dir ./pre-upgrade --backup-recipient ./backup-cert.pem
```

`--chart` instead of `--to` upgrades to a chart that the CLI does not verify:

```sh
CHART=oci://registry.example.com/nullify/charts/nullify
nullify selfhosted upgrade --kube-context prod --chart "$CHART" --version 1.2.3
nullify selfhosted upgrade --kube-context prod --chart "$CHART" --version 1.2.3 \
  --apply --backup-dir ./pre-upgrade --backup-recipient ./backup-cert.pem
```

For an offline release, point `--chart` at your local chart directory or archive and omit `--version`. Mirror the images first. By default the upgrade reuses your installed values. Use `-f` once per local replacement values file.

The first command previews the upgrade. With `--apply`, the CLI backs up the release before Helm upgrades it. `backup`, `restore`, `rollback`, `migrate up`, `maintenance on|off` and `license install` also preview without `--apply`, and no command asks a question with `--yes`. Use an empty directory on encrypted storage. The PEM certificate encrypts the key Secrets. Database dumps are unencrypted. For cloud-token database authentication take provider snapshots and pass `--backup-skip-databases`. The backup before the upgrade leaves out the vulnerability database, because the vulnerability data snapshot or import makes it again: pass `--backup-include-vuln-database` to dump it too. The CLI tries an interrupted database dump up to 3 times. After the upgrade, the CLI runs health checks and a smoke test. Without `--backup-dir`, the backup goes to a new folder under `~/.nullify/selfhosted/installs/`, encrypted to the certificate that `setup` made. When `setup` saved no certificate on the cluster, pass `--backup-recipient <cert.pem>`, or `--backup-recipient-new <dir>` to make a key pair there: keep its private key `backup-key.pem`, because a restore needs it. `update` with no subcommand is the earlier name of `upgrade`; `update check` and `update notes` list new releases and their notes.

### Multiple Instances

```sh
# Log in to a second instance
nullify auth login --host api.staging.nullify.ai

# Switch the active instance
nullify auth switch --host api.staging.nullify.ai

# List configured instances
nullify auth switch
```

## Commands

### Core

| Command | Description |
|---------|-------------|
| `nullify` / `nullify chat [prompt]` | Interactive chat in a terminal (see [Interactive chat](#interactive-chat)); `-p` prints one answer |
| `nullify agent` | Start, watch and control agent sessions (see [Agent sessions](#agent-sessions)), and link this machine (see [Agent hosts](#agent-hosts)) |
| `nullify review` | Security review of your local change (see [Security review of a change](#security-review-of-a-change)) |
| `nullify init` | Interactive setup wizard (instance, auth, MCP config); asks before it writes each MCP config |
| `nullify selfhosted` | [Install, check and upgrade a self-hosted Kubernetes release](#operate-a-kubernetes-release) |
| `nullify status` | Security posture overview with finding counts by scanner |
| `nullify findings` | List findings across all scanner types with filters (same as `nullify findings list`) |
| `nullify findings allowlist` | Suppress a finding, with a required reason and allowlist type |
| `nullify findings unallowlist` | Re-open an allowlisted finding, with a required reason |
| `nullify findings archive` / `unarchive` | Archive or restore a finding (CSPM) |
| `nullify findings mark-false-positive` / `unmark-false-positive` | Set or clear the false positive mark |
| `nullify findings get` / `triage` | Read a finding or its AI triage |
| `nullify findings create-ticket` / `delete-ticket` | Manage the ticket of a finding |
| `nullify findings feedback` / `get-feedback` | Record or read feedback on a finding of any type |
| `nullify fix <finding-id>` | Generate an autofix for a finding and wait for it (`--create-pr` reports the pull request it opened, `--no-wait` returns at once) |
| `nullify findings fix-status` / `fix-diff` | Read the state and pull requests of a finding's autofix run, or the change it proposes |
| `nullify repos` | List every monitored repository |
| `nullify repos current` | Show the repository of the git remote, its ID and whether it is monitored |
| `nullify sbom get` | Get the latest SBOM of each project in a repository, or of one with `--project-id` |
| `nullify threat list` / `get` / `create` | List, read or create threat investigations (`--severity` takes `critical`, `high`, `medium`, `low` or `informational`) |
| `nullify threat catalog` / `investigate` / `remediate` | [Manage threats](#manage-nullify-from-the-command-line) |
| `nullify open` | Open the Nullify dashboard in your browser |

### Manage Nullify

| Command | Description |
|---------|-------------|
| `nullify settings` | Read and change [every setting](#manage-nullify-from-the-command-line) of your organisation |
| `nullify ways-of-working` | Tell Nullify how your organisation and teams work |
| `nullify campaigns` | List, create, edit, pause, resume, close and delete remediation campaigns |
| `nullify proposals` / `nullify strategy` | Accept or reject what Nullify proposes, and change your goals |
| `nullify actions` | List, answer, dismiss, snooze, reopen and assign action items |
| `nullify pr-reviews` | List and start reviews, and exempt a pull request |
| `nullify autofix` | List, retry and stop batches of fixes |
| `nullify fix-work` | On a self-hosted installation: list, check again and end the fixes that are stuck (`--service sast` or `sca`) |

### Developer firewall package API

`nullify api pkgfirewall` commands require a server that provides the Developer firewall package API. If the server does not support a requested route, the command exits with an error saying that the Developer firewall package operation is unavailable on that server. A missing record or an access denial remains a separate error; changing credentials does not add a missing route.

### Authentication

| Command | Description |
|---------|-------------|
| `nullify auth login` | Authenticate via browser SSO; asks which organization to use when you have several; `--no-browser` (automatic over SSH) prints the address to open |
| `nullify auth logout` | Clear stored credentials for a host, or on a self-hosted installation the login of one organization |
| `nullify auth status` | Show auth state, host, auth host, organization, and token expiry |
| `nullify auth token` | Print raw access token to stdout (pipe-friendly) |
| `nullify auth switch` | Switch active instance or list configured instances |
| `nullify auth config` | Print the effective host, auth host, data host, and organization as JSON |
| `nullify whoami` | Show the host, the auth source (a login, an API token or a GitHub Actions token), and the organization commands run as. It checks an API token or a GitHub Actions token with the server |
| `nullify org list` | List the organizations you can use, and which one commands run as and why |
| `nullify org use <name\|id>` | Remember the organization commands run as (and, through the Nullify router, its instance) |

### Scanning

| Command | Description |
|---------|-------------|
| `nullify pentest` | Request a pentest assessment of an application, list and stop pentests, and run one on a schedule |
| `nullify bughunt` | Cloud-based automated bug hunting: `status`, `enable`, `disable`, `run`, `scans` and `stop` |
| `nullify secrets scan-file` | Local secret scan of a single file or stdin buffer; no API call or network access |
| `nullify scan start` / `status <scanId>` | Start a cloud scan, or check the status of one |
| `nullify scan repository` | Scan the default branch of a repository (`--type` takes `sast`, `sca`, `secrets` or `scpm`) |
| `nullify scan rescan-failed` | Scan the repositories again whose last scan failed or did not finish (`--service` and `--limit` select less) |
| `nullify scan runs` | List a repository's scan runs (`--type` takes `sast`, `sca`, `sca_dependencies`, `sca_containers` or `secrets`) |

### CI/CD

| Command | Description |
|---------|-------------|
| `nullify ci gate` | Quality gate for the repository being built — exits non-zero when its open findings meet the severity threshold |
| `nullify ci report` | Markdown (or `--format sarif`) summary of the repository's open findings, for PR comments |
| `nullify deps analyze` | Malware gate for dependencies (exit 20 on a suspicious package, 30 on a malicious one) |

`ci gate` and `ci report` cover one repository. They read its ID from GitHub Actions (`GITHUB_REPOSITORY_ID`), GitLab CI (`CI_PROJECT_ID`), Bitbucket Pipelines (`BITBUCKET_REPO_UUID`) or Azure Pipelines with Azure Repos (`BUILD_REPOSITORY_ID`). Elsewhere, pass `--repository-id <provider repository ID>`, or `--all-repositories` to gate on every repository; with neither, they exit 4. `--severity-threshold` applies to every scanner; secrets findings, and findings of unknown severity, count at any threshold. Pentest, bug hunt and cloud findings have no repository, so they count in every repository's gate. Exit codes: 0 pass, 1 findings at or above the threshold, 2 authentication failed or a scanner refused access, 3 an API or network failure, 4 invalid flags, no repository ID, a repository that Nullify does not monitor or that the token cannot see, or no finished scan. An unmonitored repository has no findings, so it never passes. The same is true for a repository that the `--type` scanner, or without `--type` every scanner, never finished a scan of. When only some scanners have finished one, the result names the others in the line `Not scanned, so not covered`. A token that is limited to teams cannot see the scan state of a scanner without findings of its teams: the gate then passes and says `No scan state for this token`. To check this, both commands read the repository list, which needs the `config:read` permission. With a token that is limited to teams, findings that belong to other teams are not counted: use a token with full access for a complete gate. When the token cannot see the repository, the gate exits 4. `ci report` then lists the findings of its teams and says that it is not complete, if there are any and the provider repository ID is given.

`deps analyze` reads the malware verdict and known vulnerabilities of each new or changed dependency from the Nullify dependency index. It fails (exit 1) when a dependency has no verdict, because the index is still analysing the version (pass `--wait` to wait for it) or has not analysed it, so a pass always means every dependency was judged benign. A self-hosted installation has no malware analysis of packages: there the gate decides on known malicious packages and on advisories, says so, and reports the other versions as `not_analysed`. A benign version with a known vulnerability fails `--fail-on=vulnerable` (exit 10). Pass `--fail-on=none` to report without gating.

### Tooling

| Command | Description |
|---------|-------------|
| `nullify mcp serve` | Start the MCP server for AI coding tools |
| `nullify mcp login` | Sign in to the hosted MCP server for `nullify mcp serve --remote` |
| `nullify lsp` | Start the language server that shows Nullify results in an editor ([guide](docs/language-server.md)) |
| `nullify completion` | Generate shell completions (bash, zsh, fish, powershell) |
| `nullify api` | Direct API access, one command per API route (see [Command stability](#command-stability)) |
| `nullify update` | Install the latest release now, or the release that your self-hosted installation ships (`--check` only reports it, `--version` names another one) |
| `nullify version` | Show the version, commit, build date, Go version, and platform |

## Manage Nullify from the command line

Add `--dry-run` to a command that makes a change to see the request without sending it.

```sh
# Settings: list the sections, read one, change it
nullify settings list
nullify settings get pull-requests
nullify settings set pull-requests prReviewsEnabled=true pushScansEnabled=true --dry-run
nullify settings set manager automatedThreatInvestigations=true
nullify settings set dependencies internalNamespaces=@@acme,go.acme.com/platform

# Ways of working, for your organisation or for one team
nullify ways-of-working set --file ways-of-working.md
nullify ways-of-working add --team <team-id> --title "Reviews" --description "Two approvals on payments code"

# Campaigns
nullify campaigns create --title "Fix urgent dependencies" --type Dependencies --priority URGENT
nullify campaigns pause <campaign-id>
nullify campaigns close <campaign-id>
nullify proposals list
nullify proposals accept <proposal-id>

# Action items
nullify actions list
nullify actions answer <id> --option <option-id> --reason "Agreed with the platform team"

# Threats
nullify threat catalog --verdict affected
nullify threat investigate <threat-id>
nullify threat remediate <investigation-id>

# Bug hunts and pentests
nullify bughunt status
nullify bughunt enable
nullify pentest schedule set <application-id> --cadence weekly --first-run 2027-01-04 --credential <credential-id>
```

A setting keeps its value unless you name it. Write `true` or `false` for a switch, commas between the items of a list, and JSON for a structured setting. `@file` reads a value from a file, and `@@` starts a value that itself begins with `@`, such as a package scope. `nullify settings set` prints each value before and after. If another person saved a change between the read and the write, sections that have a revision refuse the change: run the command again.

## Findings

```sh
# All findings across every scanner
nullify findings

# Filter by severity and scanner type
nullify findings --severity critical --type sast

# Filter by repository and status
nullify findings --repo my-repo --status open

# Limit results
nullify findings --limit 50

# List CSPM or SCPM findings in one UTC window
nullify findings list --type cspm --from 2026-11-01T00:00:00Z --to 2026-11-02T00:00:00Z
nullify findings list --type scpm
```

`--type` accepts `sast`, `sca_dependencies`, `sca_containers`, `secrets`, `secrets_sensitive_data`, `pentest`, `bughunt`, `cspm` and `scpm`. An unknown type is an error.

`--type secrets` lists credentials and sensitive data together. To act on a listed finding, pass the `type` value of its row, for example `nullify findings get abc123 --type SecretsSensitiveData`. In a verb, `secrets` means credentials only.

The output reports `total`, `returned` and `truncated`:

| Result | Meaning |
|--------|---------|
| `total` 0, exit 0 | No finding matches the filters |
| `truncated` true, exit 0 | More findings exist; raise `--limit` |
| Exit 3 | An API or network failure, including no access (401 or 403) |

Act on a finding. Allowlisting needs a reason and an explicit type: `UserFalsePositive` when triage was wrong, `UserAssumeRisk` when the risk is real and accepted, `UserFixed` or `UserOther` otherwise. The server records the reason and the type for every finding type. For a CSPM false positive, use `findings mark-false-positive`: allowlisting with `UserFalsePositive` does not set `is_false_positive` on a CSPM finding.

```sh
nullify findings mark-false-positive abc123 --type cspm --reason "Bucket is public by design"
nullify findings allowlist abc123 --type sast --allowlist-type UserFalsePositive --reason "Test fixture"
nullify findings unallowlist abc123 --type cspm --reason "Bucket is no longer public"
nullify findings archive abc123 --type cspm
nullify findings feedback abc123 --verdict wrong --comment "Not reachable from the internet"
```

Raw API commands follow the API spec: `nullify api cspm create-allowlist-by-id`, `create-unallowlist-by-id`, `create-archive-by-id`, `create-unarchive-by-id`, `create-mark-false-positive-by-id`, `create-unmark-false-positive-by-id`, `patch-findings`, `get-triage` and `delete-ticket`.

## Command stability

`spec/command-names.lock` fixes the name of each API command, and `spec/command-surface.tsv` lists every command and flag. CI fails if a command or flag disappears unless `internal/commands/surface_decisions.go` records the decision. A moved command keeps working as a deprecated alias that calls the new route. See [CHANGELOG.md](CHANGELOG.md) for the moves.

## Pentest Scans

`nullify pentest` requests a pentest assessment of an application that is configured in Nullify, as the dashboard's **Request assessment** button does. Nullify reviews every request before the pentest runs, or on a self-hosted installation an administrator does. The command then returns with the scan awaiting review and no traffic sent to the target yet. The target must be confirmed as non-production.

```sh
# The application's only deployment
nullify pentest --app-name "My REST API"

# One deployment of an application with several
nullify pentest --app-id 01HXYZ... --target-host https://api.myapp.dev
```

When `--target-host` includes a path, the path must match the deployment.

The API schema, credentials and repository come from the application's configuration in Nullify.

Check the request with `nullify pentest get-pentest-scans <scan-id>`.

Migrating from an earlier version: `--auth-config`, `--github-repo` and `--local` are removed, and passing one fails with an unknown-flag error. Configure the API schema and credentials on the application in Nullify.

## CI/CD Integration

### Quality Gate

Block PRs and deployments when findings exceed a severity threshold:

```yaml
# .github/workflows/security.yml
name: Security Gate
on: [pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Nullify CLI
        run: curl -sSfL https://raw.githubusercontent.com/Nullify-Platform/cli/main/install.sh | sh

      - name: Security Gate
        run: nullify ci gate --severity-threshold high
        env:
          NULLIFY_HOST: ${{ vars.NULLIFY_HOST }}
          NULLIFY_TOKEN: ${{ secrets.NULLIFY_TOKEN }}
```

### PR Security Summary

Add a security report to your pull request:

```yaml
      - name: Security Report
        run: nullify ci report >> $GITHUB_STEP_SUMMARY
        env:
          NULLIFY_HOST: ${{ vars.NULLIFY_HOST }}
          NULLIFY_TOKEN: ${{ secrets.NULLIFY_TOKEN }}
```

## MCP Server

The CLI includes a built-in [Model Context Protocol](https://modelcontextprotocol.io/) server with about 50 tools, giving AI coding assistants access to your security data. Capabilities include:

- **Query**: findings, repositories, applications, SBOMs and dependencies, scan runs, cloud scans, metrics and trends
- **Triage**: allowlist and unallowlist a finding of any type, and record feedback. Archive, unarchive and mark false positive are for CSPM findings only, and unmark false positive covers CSPM and SCPM findings.
- **Remediate**: start AI-powered fixes, then follow them with `nullify_get_fix_status` and `nullify_get_fix_diff`
- **Track**: campaigns, action items, SLA policies and threat investigations

On Nullify Cloud, the hosted Nullify MCP server at `https://mcp.nullify.ai/mcp` is the recommended way to connect an AI tool: it needs no local binary and you sign in through your browser. A self-hosted installation, and the Nullify plugins for Claude Code and Codex, use the local server that `nullify mcp serve` runs without `--remote`.

The default tool set is small and read-only. While an agent writes code, it uses these tools:

- `nullify_get_file_context` before it edits a file: the open findings on the file, what Nullify remembers about it, the written rules of your organization and of the owning teams, who owns it and what its project does. `notRead` names each part that could not be read.
- `nullify_check_package` before it adds a package: the decision of your package policy. For a refused version it gives the nearest version that the policy allows, among the versions your repositories use or your package firewall let through. Nullify has no list of every published version, so another allowed version can exist.
- `nullify_scan_diff_security` before it finishes: secrets and unsafe code in the lines that the git changes add, new files included. It runs on your machine and is not a full scan.

The server tells the client when to use each tool, and the `review-local-change` prompt runs the three checks on your uncommitted change. Ownership, memory and ways of working tools of their own are in `--tools dev`, `sec` and `all`, because `nullify_get_file_context` already answers from all of them.

`nullify mcp serve --tools findings-write` adds every tool that changes a finding: allowlist, fix, ticket, feedback, archive and false positive. `--tools default-write` is the default set plus those tools, starting a cloud scan, recording a threat investigation, saving or retracting a memory, and `nullify_request_package_exception`, which asks your security team for an exception for a refused package as `nullify packages request` does. `--tools all` has every tool. Every tool that changes state carries the destructive annotation, so a client can ask a person first. `spec/mcp-tools.tsv` lists every tool, its access and its tool sets.

`nullify mcp serve --tools selfhosted` operates a self-hosted install through your kubeconfig and needs no Nullify login. Its tools (`selfhosted_status`, `selfhosted_logs` and others) run the matching `nullify selfhosted` command with JSON output and mask credentials. `selfhosted_health`, `selfhosted_doctor`, `selfhosted_diagnose` and `selfhosted_migrate_plan` create temporary Pods or Jobs in the cluster, so they carry no read-only hint. `--tools selfhosted-write` adds the tools that change the install in two steps: `selfhosted_plan` runs the dry run of an install, upgrade, migration, backup, restore, rollback, licence install, maintenance switch or pull secret refresh and returns a `plan_id`, a summary and a preview; `selfhosted_apply` runs that plan with the same `action` and `args` and `confirm: true`. A plan expires after 10 minutes, runs once, and is refused when the install or a local file argument changed after it. A cancelled apply does not stop the change. A long change, check or dry run returns an `operation_id` that `selfhosted_apply_status` reads. Uninstall, purge, key rotation and forced actions are not available as tools.

`nullify mcp serve --remote` runs no tools itself: it relays to the hosted server at `https://mcp.nullify.ai/mcp` (`--remote-url` names another `nullify.ai` server), for a client that starts MCP servers only over stdio. A client that connects to an MCP server over HTTP can use the hosted server directly and needs no relay. The relay signs in to the hosted server in your browser as its own OAuth client, not with your `nullify auth login` session, and keeps that sign-in in `~/.nullify/mcp-remote.json`. Run `nullify mcp login` first when your client gives an MCP server little time to start. For automation without a browser, set `NULLIFY_MCP_TOKEN` to a token for the hosted server: the relay then sends only that token, never signs in or refreshes, and does not write it to disk. `--tools` and `--repo` apply only to the local server.

### Setup

`nullify integrate all --scope user` sets up each coding agent that it finds: the MCP server, the guidance and the hooks. For Claude Code and Codex the hooks come from the plugin, and the command prints how to install it. The hooks check package installs, commits and pushes before they run, scan each changed file for secrets, and check the changes again when the agent finishes. They run on your computer. When your Git policy checks for secrets, a commit or push with a possible secret is classified with AI, without the value. Run `nullify integrate <agent> --dry-run` to see the changes first.

| Agent or editor | Command | Hooks |
|------|------|------|
| Claude Code | `nullify integrate claude-code` | From the [plugin](integrations/claude-code/) |
| Codex | `nullify integrate codex` | From the [plugin](integrations/codex/) |
| Cursor | `nullify integrate cursor` | With `--scope user` |
| GitHub Copilot CLI | `nullify integrate copilot` | With `--scope user` |
| Gemini CLI | `nullify integrate gemini` | With `--scope user` |
| Google Antigravity | `nullify integrate antigravity` | With `--scope user` |
| OpenCode 2 | `nullify integrate opencode` | With `--scope user`, as a plugin |
| Kiro | `nullify integrate kiro` | With `--scope user` |
| Devin CLI and Devin Desktop | `nullify integrate devin` | With `--scope user` |
| JetBrains Junie | `nullify integrate junie` | With `--scope user` |
| VS Code | `nullify integrate vscode` | None; use the Git hooks |
| Visual Studio | `nullify integrate visual-studio` | None; use the Git hooks |
| JetBrains AI Assistant, Xcode | `nullify integrate jetbrains`, `nullify integrate xcode` print the steps | None; use the Git hooks |

`nullify hooks install --pre-commit --pre-push` adds the Git hooks to a repository. To add only the MCP server yourself:

| Tool | How to add the server |
|------|-----------------------|
| Claude Code | Install the [Nullify Claude Code plugin](integrations/claude-code/), which starts the local server, or `claude mcp add --scope user nullify -- nullify mcp serve`, or `.mcp.json` in the project root with the `mcpServers` snippet below |
| Codex | Install the [Nullify Codex plugin](integrations/codex/) from the public Git marketplace, or run `nullify integrate codex` to configure MCP directly |
| GitHub Copilot CLI | Install the [read-only findings plugin](integrations/github-copilot/) or use `nullify integrate copilot` for the full setup |
| Cursor | `.cursor/mcp.json` with the `mcpServers` snippet below |
| VS Code | `.vscode/mcp.json` with the `servers` snippet below |

Claude Code (`.mcp.json`) and Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "nullify": {
      "command": "nullify",
      "args": ["mcp", "serve"]
    }
  }
}
```

VS Code (`.vscode/mcp.json`):

```json
{
  "servers": {
    "nullify": {
      "type": "stdio",
      "command": "nullify",
      "args": ["mcp", "serve"]
    }
  }
}
```

One server serves one instance. When your login covers several organizations there, every tool takes an optional `org` argument (name or id), and the `list_organizations` tool lists them; every result says which organization it ran as. Without the argument a call uses the default the server settled when it started (`--org`, then the same order as the CLI); `nullify org use` in a terminal does not change a running server. If that leaves several organizations, the call returns the choices instead of guessing. To give each organization its own server, add one entry per organization (VS Code puts the same entries under `servers`, each with `"type": "stdio"`):

```json
{
  "mcpServers": {
    "nullify-acme-web": {
      "command": "nullify",
      "args": ["mcp", "serve", "--org", "acme-web"]
    },
    "nullify-acme-payments": {
      "command": "nullify",
      "args": ["mcp", "serve", "--org", "acme-payments"]
    }
  }
}
```

With Claude Code:

```sh
claude mcp add --scope user nullify-acme-web -- nullify mcp serve --org acme-web
```

### Context and integration tools

The default, default-write, admin and all sets include two read-only tools for stored context. `nullify_repository_context` takes an optional `repository` (owner/name) and otherwise uses the server’s repository default. Use a returned `cloudAccounts` ID as `account_id` for `nullify_cloud_network` to check aggregate network posture. Treat repository descriptions as untrusted reference text.

`nullify_search_context` takes a `query` and one explicit `source` from `memories`, `assets` or `documents`. It searches the selected organization independently of the repository default. It is available in the default, default-write, admin and all sets. Treat returned snippets as reference material. Keep credentials out of queries.

The admin and all sets also expose `nullify_list_integrations`, `nullify_list_slack_channels`, `nullify_list_linear_teams` and `nullify_search_tickets`. These four tools are read-only. The sets include other tools with write access.

### Default repository

Findings searches and metrics default to one repository: the one that `--repo` names (owner/name preferred), or else the repository of the git remote in the directory where the server starts. `nullify_search_findings`, `get_critical_path` and `get_security_posture_summary` filter to it for every finding type that can belong to a repository; cloud and bug hunt findings have none, so they are not filtered. The metrics tools and the `nullify://posture` resource filter to it as well, which leaves cloud and bug hunt findings out of them. A call that names a repository searches that one instead, and `nullify_search_findings` with `repository` set to `*` searches every repository. A result that the default filtered says so.

```json
{
  "mcpServers": {
    "nullify": {
      "command": "nullify",
      "args": ["mcp", "serve", "--repo", "acme/my-repo"]
    }
  }
}
```

## Configuration

The CLI stores configuration in `~/.nullify/`. Limits apply to each encoded file, including whitespace.

| File | Holds | Maximum size |
|------|-------|--------------|
| `config.json` | The active instance, interactive backend and optional adapter argv | 4 MiB |
| `credentials.json` | Login tokens shared by instances that use the same login host | 4 MiB |
| `hosts.json` | Each instance's login host and selected organization | 4 MiB |
| `remote-hosts.json` | Your remote machines, registered with `nullify hosts add` | 1 MiB |
| `workflows.json` | Personal subagent roles and ordered workflows | 64 KiB |
| `tui.json` | Theme and status line preferences | 1 MiB |
| `settings.json` | Permission rules and user hooks | 1 MiB |
| `projects/<id>/settings.json` | Remembered permission rules for one project | 1 MiB |
| `hook-approvals.json` | Approved project hooks and script hashes | 16 MiB |

The CLI checks these files before reading or replacing them. It refuses oversized files and symbolic links to individual files. The `~/.nullify/` folder itself can be a symbolic link. The 1 MiB settings limit also applies to a project's `.nullify/settings.json` and `.nullify/settings.local.json`.

If a file exceeds its limit, back it up privately, reduce its size, and retry. When preferences cannot be read, theme and status line changes apply only to the current session. Restart the CLI after repairing `tui.json`.

Host resolution priority:

1. `--host` flag
2. `NULLIFY_HOST` environment variable
3. Config file (`~/.nullify/config.json`)

When the host is `nullify.ai`, the CLI signs in and refreshes tokens on nullify.ai and sends data requests to the selected organization's instance. The GitHub token exchange in GitHub Actions (`--github-token`) needs your Nullify Cloud instance host, not `nullify.ai`.

### Global Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--host` | Nullify instance (e.g., `acme.nullify.ai`), or `nullify.ai` to sign in through the Nullify router | From config |
| `--org` | Organization to run as, by name or id (see [Organizations](#organizations)) | |
| `--output, -o` | Output format (`json`, `table`, `yaml`) | `table` in a terminal, `json` when piped |
| `--verbose, -v` | Enable verbose logging | `false` |
| `--debug, -d` | Enable debug logging | `false` |
| `--nullify-token` | API token (overrides stored credentials) | |
| `--github-token` | GitHub user token to exchange for a Nullify token (Nullify Cloud, in GitHub Actions) | |

## Requirements

- **macOS or Linux** (amd64 or arm64), or **Windows** (amd64, which Windows on Arm also runs)
- **macOS, Linux, or Windows** (amd64 or arm64)
- A [Nullify](https://nullify.ai) instance — [request access](https://nullify.ai)

## Documentation

Full documentation is available at **[docs.nullify.ai](https://docs.nullify.ai)**.

## Contributing

Contributions are welcome. Please open an issue or submit a pull request.

A change that customers notice needs a changelog entry: add a new file in [changelog/](changelog/README.md), and do not edit `CHANGELOG.md`.

## License

[MIT](LICENSE)
