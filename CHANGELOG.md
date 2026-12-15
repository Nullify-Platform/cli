# Changelog

## Unreleased

### Fixed

- `nullify selfhosted` maintenance operations are safer. **Breaking:** a command that changes the cluster needs `--kube-context`, `K8S_CONTEXT` or an install profile with a kube context, and no longer uses the current kubeconfig context; with `--host` it stops when the release serves another API address. The maintenance lock names each run (`user@host/<run id>`), so a second terminal or an assistant tool cannot take the lock of a running upgrade, and the running operation renews it every 5 minutes. `maintenance off` refuses a running or unfinished upgrade, rollback or restore without `--force`, `migrate up` never removes a lock that it did not take, and a new upgrade, `maintenance on`, rollback or restore refuses to replace an unfinished journal. `upgrade --resume` and `migrate up --resume` verify the release again and check the chart SHA-256 of the journal, need the same `--chart` again for an unverified chart, and apply the downgrade rules again. helm reads a private copy of the verified chart. A failure or Ctrl-C before `helm upgrade` starts the workloads again with their earlier replicas and CronJob states, closes the journal so that it cannot resume, and frees the lock; after it, the journal is `interrupted` and `upgrade --resume` detects a pending helm release. A resumed backup step completes. `rollback` needs `checksums.sha256`. `backup`, `install`, `secrets init`, `restore` and `uninstall` respect the lock. The upgrade preview names `--apply`.
- Compatibility checks reject body fields in closed empty object schemas, use the same executable across phases when its path contains symlinks, and support a relative temporary directory.

### Added

- `nullify selfhosted` (also `nullify k8s` and `nullify self-hosted`) runs every customer operator command in the CLI, from the new `github.com/nullify-platform/cli/selfhosted` module, with no `nullify-k8s` binary. It has install profiles (`install add|use|list|remove`, stored in `~/.nullify/selfhosted/installs.yaml`), `status` and `version` from the install API (`GET /admin/install`) with a fallback to the cluster, `update check` and `update notes`, `release download|verify`, `bundle import`, `images list|mirror`, `registry login|status|pull-secret refresh`, `license show|request|install` and `license usage export`, `config init|validate|render|diff`, `diagnose`, `events`, `rollout status`, `certs status`, `health --watch`, `logs --tail --since` and `vulndata status|import`. `install --license nullify-license.json` stores the licence file in the Secret `<release>-license`, sets the settings that the licence decides (connectivity, region, billing and AI) and stops on a conflicting value; unless `--chart` is set, it pulls the signed chart of the newest licensed release by digest with the licence credential and verifies it, or uses the chart that `bundle import` cached for an air-gapped licence. The CLI checks the signatures of the release index and `release.json`, the chart digest and archive, and offline bundles before it uses them, and `images mirror` copies images with their signatures. `upgrade --to <version>` upgrades to a verified release in maintenance mode, with a lock, a journal, a backup before `secrets init`, checks, `--resume` and version skew checks; `migrate plan|status|up`, `rollback --backup`, `maintenance on|off|status|unlock` and `backup create|list|verify` are new. The global flags `--install`, `--host`, `--license`, `--dist-url`, `--output text|json` and `--yes` apply to every command. `--output json` prints one envelope with schema `nullify.selfhosted/v1`, and `status` gives in `data` the facts that change only when the release changes: `release`, `namespace`, `revision`, `version`, `chartVersion`, `licenseId`, `migrationVersion` and `maintenance`. Every command that changes an installed release previews without `--apply`, and no command asks a question with `--yes`. When the selected install profile is air-gapped, the CLI does not update itself and makes no call to Nullify. MCP tool sets `selfhosted` and `selfhosted-write`, and a `selfhosted` chat tool on self-hosted hosts, run these commands with no Nullify login: reads run directly with credentials masked, and a change runs as a plan (the dry run) and then an apply of that plan, which is refused when the release changed after the plan; in the chat every change needs your approval. **Breaking for `nullify selfhosted` and `nullify k8s` scripts.** `nullify k8s update` is now `nullify selfhosted upgrade`; `update` with no subcommand still runs it. `support-bundle` writes aggregate Pod health counts only by default, as the earlier `nullify k8s support-bundle` did; `--full` writes the full bundle with redacted logs (`--summary-only` is still accepted). `uninstall`, `backup`, `restore` and `license install` only preview without `--apply`. `uninstall --purge` and `restore --secrets-only --force` need `--confirm-release <release>` or the release name typed on a terminal; `--yes` alone does not confirm them. The file flags `--output` of `install`, `values init` and `config init` are now `--values-output`, of `support-bundle` and `license usage-export` are now `--file`, and of `backup` is now `--dir`, because `--output` selects text or JSON. `-o` still names the file of `install`, `values init`, `config init`, `support-bundle` and `license usage-export` but is deprecated. `info` and `status` stop when `--host` names another install than the cluster. See [docs/selfhosted.md](docs/selfhosted.md).
- The `chatui` package runs the terminal chat on another backend: a program implements `ChatSession` and `ChatAPI` and calls `chatui.Run`. A session that implements `AgentSession` is an agent that runs its own tools: its approvals open when they come, not when the reply ends. `Options.ChatForModel` opens another chat when a model chosen with `/model` needs one, and `Options.Welcome` and `Options.Placeholders` set the welcome text and the example prompts.
- `cmd.Embed` and `cmd.ExecuteContext` run the commands of this CLI inside another binary that adds commands of its own. The embedding binary sets its version and its update, and can add models of its own backend to the chat.
- An approval that is answered somewhere else, or that the server settles, closes its panel in the chat.
- `make compat COMPAT_FLAGS="--spec <bundle>"` reports whether every API command method and path exists in the supplied bundle, including read-only commands and commands that need arguments. Routes from supplemental specifications must also exist in that bundle.

- `make compat` with `--spec` checks destructive MCP tools against a local capture server with synthetic credentials, including each supported finding type. The report names missing fixtures and request shapes absent from the bundle.

### Changed

- The MCP `get_sbom` tool requests only the newest revision and returns its metadata and a short-lived download URL instead of inline SBOM documents, so large SBOM histories do not exceed the response size limit. Use `list_dependencies` for dependency questions.
- Package firewall commands report when an operation is unavailable on the server instead of a generic missing-route error. Missing records and access denials keep their own errors. API proxy prefixes that contain `pkgfirewall` do not classify unrelated operations as package firewall commands.
- The CLI updates itself in the background. At most every 6 hours a command run in a terminal checks GitHub for a newer release and installs it when its `checksums.txt` carries a Sigstore signature of the release workflow on `main`, the archive matches its checksum and the new binary runs. The next command in a terminal says what changed, or why the update failed, once. `nullify update` now installs the latest release with the same checks; `nullify update --check` keeps the old report. Set `NULLIFY_DISABLE_AUTOUPDATE=1` to turn automatic updates off. They are also off without a terminal, in CI, for `go install` and development builds, and for installs a package or version manager owns. The updater verifies the exact release tag and checksum manifest using `checksums.txt.release.sigstore.json`.
- **Breaking for scripts that allocate a pseudo-terminal.** Output defaults to a table on a terminal and JSON when piped. Pass `-o json` to request JSON in either environment. `nullify findings`, `findings get`, `repos`, `threat list` and `status` print readable tables with names, and any response with one list prints one row per item instead of `[N items]`.
- Table and error output is safe for the terminal. Control characters, escape sequences, bidi controls and invisible characters (zero-width characters, U+2028 and U+2029, the tag block) are removed from cells and error messages, tabs and newlines no longer break a table, and long cells are cut. An API error body is cut at 2 KiB and printed once.
- A link in a chat reply is clickable only when its text is its address. A link whose text shows another address, for example `[https://app.nullify.ai](https://evil.example)`, keeps its text and loses the link.
- Signed S3 and GCS addresses lose their signed query in table output, so `findings get` no longer prints a session token. `-o json` and `-o yaml` keep the full address.
- `nullify findings --severity` and `--status` refuse an unknown value and list the valid ones. An unknown value used to return no findings with exit 0.
- `nullify scan runs`, `sbom get`, `ci gate` and `ci report` accept the provider's repository id, the Nullify repository id from `nullify repos`, or `owner/name`, and find the repository from the git remote when none is given. A Nullify id used to return no results. A repository that Nullify does not monitor is named instead of returning an empty list.
- `nullify scan status` refuses an id that is not a scan id, and says when no scanner has reported on the scan yet.
- `nullify threat list` returns 25 investigations unless `--limit` says otherwise.
- `nullify ci gate` names findings of unknown severity as such, instead of saying they are at or above the threshold.
- `nullify whoami` prints the expiry after any token refresh, as `expires_at` (Unix time, as before) and `expires` (RFC 3339). It printed the expiry from before the refresh.
- `nullify deps analyze` compares against the merge base, so a change on the base branch no longer shows as a change of yours. A dependency added to `package.json` with no lockfile change is analysed. `--wait` follows every analysis together under one timeout and prints progress.
- `nullify init` asks before it writes each MCP config file, and writes nothing without a terminal. It no longer runs `claude mcp add --scope user`, which changed your global Claude Code settings; it prints the command for you to run.
- `get_findings_for_repo` uses the server's repository when none is given and refuses when there is none, `repository: "*"` searches every repository, and results are compact and capped at 50 findings per type. `get_security_posture_summary` takes `repository` (`"*"` for all) and says in `scope` what it covered.
- The chat ends a reply at once when Nullify reports that the reply failed. When Nullify sends nothing for 30 seconds, the CLI reads the chat once and shows a stored reply, or says that it is still waiting. A reply with no update for 2 minutes says that Nullify did not answer and names the chat, the request and the log, instead of blaming the connection.
- Esc gives control back after 5 seconds when Nullify does not confirm the stop.
- Each `nullify` and `nullify -p` run starts a new chat, so scripts no longer add to the interactive chat. On a Nullify server that keeps one chat per person, the run uses that chat and says so.
- The chat sends the repository of the folder and its branch in their own field to a server that reads it (one with review mode), and no longer asks Nullify to read `NULLIFY.md` on every turn.
- A Nullify server without local tools is named when the chat opens.
- The spinner shows what Nullify reports it is doing, or "Waiting for Nullify…", instead of made-up steps such as "Fuzzing…".
- A slash command typed with more lines is not run; Nullify asks you to put it on one line and keeps the text. Esc esc clears the input, also while a reply runs.
- The trust question starts on Yes in a git repository.
- `/resume` lists this folder's chats first, with relative times.
- Secret values in the output of local tools and of `!` commands are replaced with `[secret withheld: <rule>]` before they go to Nullify, with one line naming where. Every secret is withheld, however many the output holds, and a read or search that shows only part of a private key withholds those lines too.
- Commands that Nullify runs no longer see environment variables whose names end in `_KEY`, `_PASS`, `_PWD`, `_AUTH`, `_COOKIE`, `_SESSION` or `WEBHOOK`.
- `nullify auth login` asks which organization to use when your sign-in covers several, by number or name, instead of failing after sign-in. Without a terminal, the error lists the `--org` values. It says when the browser could not be opened.
- Reading stored credentials no longer rewrites the credentials file outside the store lock.
- `nullify api` follows the API that prod serves (bundle of 10 December 2026). `nullify api orchestrator create-retriage` no longer requires `message.ticketProvider` or `message.headCommit`, which the API no longer requires. New commands cover source control connections, the webhook relay and GitHub App status, Azure DevOps Server and Bitbucket Data Center connections, tenant retention and purge on a self-hosted install, the Kubernetes collector upload, application folder membership status and exploit validation readiness. `nullify api orchestrator create-scans-by-id` takes `outageRescanActionId`.
- The MCP tools `list_teams`, `list_applications`, `list_campaigns` and `list_action_items` can read past the first page. `list_teams` takes `next_token` (the `nextToken` of the previous result), `list_applications` takes `offset`, and `list_campaigns` and `list_action_items` take `page`, starting at 1. Calls without them return the first page as before.
- `nullify api context create-azure-connector-pr-runs-recover-by-id` and `create-gcp-connector-pr-runs-recover-by-id` are removed. Their routes admit only Nullify staff, so every customer call failed with 403. The Azure and GCP connector pull request run commands that customers use stay.
- `--host`, `NULLIFY_HOST` and the configured host accept a self-hosted Nullify install: the HTTPS address of its API, outside `nullify.ai`. Without a path the API is at the root of the host, for example `https://api.nullify.example.com` as the Helm chart serves it; a path is a proxy prefix that ends in `/api`. `nullify auth login`, API tokens and the GitHub Actions token exchange run against the install itself. A self-hosted install that names a Nullify router as its login host is refused. Hosts in `nullify.ai` work as before.
- New `--ca-bundle` flag and `NULLIFY_CA_BUNDLE`: a PEM file of extra certificate authorities to trust, next to the system ones, for an install behind a private certificate authority. A file that cannot be read or holds no certificate is an error.
- `nullify api` follows the API that prod serves (bundle of 1 December 2026). `nullify api manager create-wizard-progress` is removed: prod no longer serves `POST /manager/onboarding/wizard-progress`, so every call failed. `nullify api admin update-pr-gate-settings` no longer documents `allowApprovingReviews`, which the API ignores, and `nullify api sast patch-findings` no longer documents `severityOverride`, which the API rejects because only Nullify staff can set it.
- `nullify ci gate` and `nullify ci report` now cover the repository being built. They sent `repository=<name>`, which no findings route reads, so every repository's gate counted every other repository's findings. They now read the repository's ID from GitHub Actions, GitLab CI, Bitbucket Pipelines or Azure Pipelines (Azure Repos), and send it the way each route scopes a request. Elsewhere, pass `--repository-id`, or `--all-repositories` for every repository. With neither, they exit 4 rather than count other repositories' findings. Pentest, bug hunt and CSPM findings have no repository and still count in every gate.
- `--severity-threshold` on `ci gate` and `ci report` applies to every scanner. It used to apply to SAST and CSPM only, so a low SCA, secrets, pentest or bug hunt finding failed a `critical` gate. Secrets findings carry no severity, so they count at any threshold, as do findings of unknown severity.
- Exit codes of `ci gate` and `ci report`: 2 now covers a scanner that refuses access (401 or 403), which exited 3, and the new 4 means invalid flags, which exited 1 like a failed gate.
- `nullify deps analyze` exits 1 when a dependency comes back with no verdict, or with an inconclusive one, so a pass means every dependency was judged. The API does not return verdicts yet, so until it does, pass `--fail-on=none` to queue analyses without gating. An unknown `--fail-on` value is an error.
- `nullify mcp serve --repo`, and the git remote it falls back to, now make the server filter findings searches and metrics to that repository. The flag used to add `?repository=` to every request, which no route reads, so nothing was filtered. A tool call that names a repository searches that one instead, and `repository: "*"` searches every repository.
- `nullify init` writes each AI client's MCP config where that client reads it. For Claude Code it runs `claude mcp add --scope user nullify -- nullify mcp serve`, or writes `.mcp.json` in the project when `claude` is not installed; it used to write `~/.claude/mcp.json`, which Claude Code does not read. For VS Code it writes `.vscode/mcp.json` with `servers` and `type: stdio`; it used to write `mcpServers`, which VS Code does not read. It no longer overwrites a config file it cannot parse, such as one with comments: it prints the entry to add by hand.
- `get_security_posture_summary` reports real totals of open findings by type and severity. It reported a page count of 0 or 1 per scanner, and fetched every bug hunt finding.
- `nullify update` compares versions, recognises development builds, and prints steps that work: the install script pinned to the new version on macOS and Linux, and the zip on Windows. It no longer suggests the Homebrew tap, which does not exist.
- `nullify open` opens `app.<instance>.nullify.ai`, or `app.nullify.ai` for an instance that signs in through the router. It opened `<instance>.nullify.ai`, which is the marketing site.
- `nullify auth logout` revokes the refresh token at Nullify before deleting the local credentials, so a copied credentials file stops working. A failed revocation prints a warning and the local credentials still go.
- `nullify auth login`, `logout` and `token` honour `NULLIFY_HOST`, in the same order as every other command: `--host`, then `NULLIFY_HOST`, then the configured host.
- `nullify whoami` reports an API token or GitHub Actions token as the sign-in, instead of "no credentials found".
- `nullify pentest` works again. It called API routes that no longer exist, so every run failed with 404. It now requests an assessment of an application configured in Nullify, as the dashboard's Request assessment button does. Nullify reviews the request before the pentest runs, so the command returns with the scan awaiting review and no traffic sent to the target. Name the application with `--app-name` or the new `--app-id`; when both are set they must name the same application. `--target-host` picks the deployment when the application has several. The command refuses a target that is not confirmed as non-production. The output is JSON with `scan_id`, `status`, `mode`, `awaiting_review`, `target_url` and `check_with`.
- `nullify pentest --local` works again. It called the retired routes `POST /dast/external` and `PATCH /dast/external/{scanId}`, so it failed with 404 after the scan, and it uploaded findings in a shape the API no longer accepts. It now runs the scanner with the `docker` CLI, records the scan with `POST /dast/pentest/scans/external`, and uploads the findings in the API's current finding shape. It keeps one finding for each identity the API derives, because the API refuses an upload that repeats one, and drops the scanner's finding about its own ZAP version. `--target-host` and `--spec-path` are required, and a `localhost` target needs `--use-host-network`. It refuses a GitHub Actions token before recording a scan, because only the credential that created an external scan can upload its findings and that token has no identity of its own. It checks that its credential can update the scan before the scan runs. A failed scan is marked failed. Ctrl-C stops the scanner, removes its container and marks the scan cancelled. The output is JSON with `scan_id`, `status`, `mode`, `application_id`, `target_url`, `findings` and `check_with`.
- `nullify pentest --local` redacts each `--header` value, in the forms a request repeats it, and credential headers such as `Authorization` and `Cookie` from the uploaded evidence. It cuts request and response bodies longer than 16 KiB. It used to upload them as the scanner printed them, and to print the scanner's log lines, which hold the headers, in full.
- `--spec-path`, `--header`, `--image-label`, `--force-pull` and `--use-host-network` apply only with `--local`. Passing one without it is an error, because an assessment uses the API schema and credentials configured on the application.
- `nullify fix` now follows the run. It used to send the request, read the diff and exit 0 without waiting for the run. CI callers now wait up to 50 minutes by default, because a run can take 45. `--timeout` sets the wait. A failed run, or a run still going at the timeout, exits 1 and prints how to check it. The run continues on the server. `--no-wait` gives the fast return: it starts the run, prints its state and exits 0. If the token expires during the wait, the command refreshes it and continues. If it cannot refresh it, the command prints `run_id`, `state` and `check_with`, and exits 3.
- `nullify mcp serve` and `nullify fix` honour `NULLIFY_HTTP_TIMEOUT`.
- `nullify ci gate` is unchanged.
- `nullify fix`: any API failure on the start request now exits 3, including 403 and 409. It exited 1 before.
- The MCP search with `limit: 0` is now an error.
- `nullify api admin delete-mapping` and `update-mapping` now print the fields of the published response only, because the published API now describes these responses. Other fields are dropped.
- For a search, `sca` means dependencies and containers. For a verb on one finding, `sca` still means the dependency route. The MCP tool `type` parameters accept the same names as the CLI.
- `get_findings_for_repo` returns `total`, `returned` and `truncated` per section, and says that cloud and bug hunt findings have no repository instead of an empty list.
- `nullify_fix_finding` now starts the run and returns at once, with a non-error result. It no longer waits and no longer takes `create_pr`. Use `nullify_get_fix_status` and `nullify_get_fix_diff`.

### Added

- `nullify review`: a security review of your local change (the working tree, `--staged`, or `--base` and `--head`; the pull request in CI). Nullify reads the code with read-only tools, so it also runs with an API token and in a folder that is not trusted. Secret values, sensitive files, binaries and generated files are left out of what is sent. `--fail-on` sets the lowest blocking severity (default `high`); low-confidence findings never block, and a secret on an added line always blocks unless `--fail-on none`. `-o text|json|sarif|markdown|github`. Exit codes match `ci gate`. A change with nothing to review exits 0 without contacting Nullify.
- `/review` and `/security-review` in the chat review the security of your change and list the findings at the end of the reply. A review turn offers Nullify only the read, glob and grep tools, whatever the permission mode.
- `--continue` (`-c`) continues the last chat in this folder that holds a message.
- Project instructions: the chat reads `NULLIFY.md`, else `AGENTS.md`, else `CLAUDE.md`, from the repository root down to the current folder (up to 16 KiB) and sends them with the first message. `/init` writes a starter `NULLIFY.md` and `/memory` lists the files in use.
- `--debug` logs the chat connection: the address, the chat and request ids, the type, ids and size of each frame and the sent actions, without tokens, cookies, message text or frame bodies.
- `nullify auth login --no-browser` prints the sign-in address instead of opening a browser, and is on by default over SSH and on Linux with no display. When the browser's last page does not load, paste its address into the terminal.
- `nullify threat list --limit`.
- Interactive chat. Run `nullify` with no arguments in a terminal, or `nullify chat [prompt]`, to chat with Nullify about the code in the current folder and about your organisation's findings, triage, pentests, campaigns, fixes and security posture. In a folder you trust, Nullify can read and search files, edit files and run commands on your computer. It asks before it changes a file or runs a command, unless a rule in `~/.nullify/settings.json` or the mode allows it. Press shift+tab to switch between asking, accepting edits and plan (read only) mode. Type `/help` for the commands and shortcuts. Actions on Nullify's side, such as opening a ticket, still wait for your approval. An approval question starts on the answer that does not approve, and ignores keys until you stop typing for a moment, so text meant for the input cannot answer it. Yes is always 1 and No is always 2. The arrow keys move only between Yes and No; an answer that also saves a rule or changes the mode is listed below them and is chosen only with its number key. A long preview scrolls with PgUp and PgDn, and End and Home go to its options and its start. An API token gives chat without local tools, for GitHub organisations only. The chat log is `~/.nullify/logs/chat.log`.
- `nullify -p "<prompt>"` prints one answer and exits, for scripts. `-p -` reads the prompt from standard input (up to 64 KiB, the largest message Nullify accepts), and `-o json` prints the reply, status, local actions and pending approvals as JSON. Print mode cannot ask, so an action that needs approval is refused. A reply stops when Nullify sends no update for 2 minutes or runs for 16 minutes, as in the interactive chat. Exit codes: 0 when the reply finishes, 1 when it fails or stops, 2 for sign-in or access, 3 for the network or a server error, and 4 for invalid flags or a prompt too large to send. A prompt with many quotes, backslashes or control characters takes more space when sent, so it can be too large below 64 KiB. `--resume <chat id>` continues a chat and `--permission-mode` sets the starting mode.
- `nullify` with no arguments still prints help when standard input or output is not a terminal, when `TERM=dumb`, or when `CI` is set to a value other than `0` or `false`.
- `make compat` checks a CLI binary against a live instance. It reads `NULLIFY_HOST` and `NULLIFY_TOKEN` from the environment, runs every `nullify api` GET command that needs no path parameter, starts `nullify mcp serve --tools all`, checks that every tool in `spec/mcp-tools.tsv` is served, and calls every read-only tool that needs no argument. GET routes that change state (the campaign metrics refresh, the Jira, Linear and Slack install starts, the caller access read that provisions a first-login user, the Teams app package and the BugHunt config read that creates a default) are skipped. It prints a JSON report with each check's status, HTTP status, error and duration, and exits 1 when a check fails. It never sends a write: other commands and tools are reported as skipped. `--bin` checks another binary, such as a release.
- `make compat COMPAT_FLAGS="--spec <bundle>"` checks the API commands that change state without sending them to the instance. Each runs against a local server with a dummy token, and every request it sends is checked against the OpenAPI bundle: the method and path must exist, and each top-level JSON body field must be in the request schema. A mismatch fails the check and names the route and field. Without `--spec`, these commands are skipped as before.
- `nullify api` adds 45 commands from the 1 December 2026 bundle, including service account tokens, scopes and policy, Google Workspace identity, Azure and GCP connector pull request runs, pentest application access policies, pull request exemptions and asset inventory fact groups. Existing commands gain the filters the API added, such as `--repository-id` on secrets finding lists.
- `nullify api` follows the API that prod serves (bundle of 19 November 2026). New commands include batch allowlist and unallowlist for every scanner, pentest schedules, credential login status and runs, Slack identity links, application folders, scanner mirror reads and code review overrides.
- `ci gate` and `ci report`: `--repository-id` and `--all-repositories`.
- The install script takes `--version <tag>` to install a specific release, sends `GITHUB_TOKEN` to the GitHub API when it is set, and has `--help`.
- MCP: `nullify_list_scan_runs` takes `scan_type` (`sca_dependencies` or `sca_containers`) and lists SCPM runs; `list_repositories` takes `next_token`; `nullify_start_cloud_scan` takes `provider`, `account_ids` and `cluster_ids`; `nullify_create_threat_investigation` takes `informational`.
- `nullify api` now follows the API published on 2 November 2026 (it was pinned to 26 May). This adds about 530 commands, including `nullify api cspm` allowlist, unallowlist, archive, unarchive, mark and unmark false positive, patch, triage and ticket delete, and a new `nullify api dast` group.
- `nullify findings` subcommands: `list`, `get`, `triage`, `allowlist`, `unallowlist`, `archive`, `unarchive`, `mark-false-positive`, `unmark-false-positive`, `create-ticket`, `delete-ticket`, `feedback` and `get-feedback`.
- `nullify findings --type` accepts `scpm`. `--from` and `--to` set time bounds. The output adds `returned` and `truncated`. Each row is the JSON that the server sent, so it holds only the fields of that row and any field that the CLI does not know.
- MCP tools in the default set: `nullify_submit_finding_feedback`, `nullify_get_finding_feedback`. `nullify_allowlist_finding`, `nullify_unallowlist_finding` and `nullify_get_finding_triage` work for CSPM, and `nullify_unallowlist_finding` and `nullify_create_ticket` work for bug hunt.
- MCP tools in the new `findings-write` set and in `all`, not in the default set: `nullify_archive_finding`, `nullify_unarchive_finding`, `nullify_mark_false_positive`, `nullify_unmark_false_positive`, `nullify_delete_ticket`.
- `nullify findings fix-status` and `fix-diff`, with the MCP tools `nullify_get_fix_status` and `nullify_get_fix_diff`.
- MCP `list_action_items`. Every MCP tool now has read-only or destructive annotations.

### Known limits

- `nullify fix` exits 1 when a run succeeded but its diff cannot be read, even when it prints a new pull request. The exit is the same as before.
- `nullify findings` and the MCP search tools use the unified search. It returns triaged findings only, and a repository filter matches the exact stored name. With no `--type` inside a repository, cloud and bug hunt findings are excluded.


### Fixed

- The GitHub Actions token exchange (`--github-token`) posted to `https://<instance>.nullify.ai/auth/github_token`, which is the marketing site, so it has failed TLS on every run since v0.13.0. It now posts to the API host.
- The MCP server recovers from an expired token. Instance APIs deny an expired token with API Gateway's own 403, not 401, and the server only refreshed on 401, so a long session saw up to five minutes of 403s every hour. A refreshable token is now also replaced six minutes before it expires.
- `nullify_list_scan_runs` sent no repository, and no scan type for SCA, so every call failed or returned nothing.
- `nullify ci report` asked for 1,000 findings per page, which the SAST, SCA and secrets routes reject above 100, so those sections were empty and the command still exited 0. It now reads every page of 100. It also counted every SCA, secrets, pentest and bug hunt finding four times, once per severity, in the summary and in SARIF.
- Closed bug hunt findings (fixed, allowlisted, archived or false positive) no longer fail `ci gate`. SAST and CSPM findings of unknown severity now count.
- `nullify deps analyze` sends the organization for a user login, waits for a cached job that is still queued, treats `timed_out` as finished, and no longer sends one idempotency key shared by every tenant.
- `nullify auth login --org` on an instance that signs in itself now selects that organization. It was ignored. An unknown name saves no login.
- A pasted dashboard host (`app.<instance>.nullify.ai`) names the instance. It became `api.app.<instance>.nullify.ai`.
- An API token with no host says to set `--host` or `NULLIFY_HOST`, instead of suggesting `nullify auth login`.
- Bug hunt allowlisting records the allowlist type, through the new POST routes. SCA, sensitive data, bug hunt and CSPM now record the type and the unallowlist reason, so the `warning` field and the stderr warning are gone.
- Secrets credential actions call `/secrets/credentials/findings/*`, not the deprecated `/secrets/findings/*` alias.
- `nullify threat create --severity` and the MCP tool send the upper-case value the server filters on. The CLI rejects an unknown severity.
- `nullify repos` lists every repository, not only the first 100.
- `nullify sbom get` returns the newest SBOM of each project, or of `--project-id`, through a download link. Large repositories failed with a 500 at the 6 MB response cap, and `--project-id` returned the oldest SBOMs first.
- `nullify scan runs --type sca` sends the scan type the route requires. `--type` also takes `sca_dependencies` and `sca_containers`.
- `nullify --version` works on a build from `go install`; it was an unknown flag.
- The install script installs `nullify.exe` on Windows (Git Bash, MSYS), refuses an archive that has no checksum instead of skipping the check, and reports a `--host` with no value or an unknown option.
- `list_applications` sends its `limit`; `nullify://recent-findings` returns the newest findings, not the highest priority; the `investigate-repo` prompt no longer searches cloud and bug hunt findings by repository; the MCP server no longer advertises resource subscriptions it does not send.
- Login refuses an empty or zero-lifetime token, and a sign-in URL that is not https on the instance's domain. `~/.nullify` is tightened to 0700 when it already exists with looser permissions. Auth requests send the CLI's User-Agent.
- `make lint-docker` no longer lints a Dockerfile that does not exist.
- `nullify api context push` asked for upload credentials at `POST /admin/context/credentials`, which the API does not serve. It now uses `POST /admin/context/ingest`, which takes the same request and returns the same response.
- A test now checks every API path that hand-written code calls, with its method where the call names one, against the vendored OpenAPI spec that the typed client is generated from. A hand-written call that keeps an old path now fails CI instead of returning 404.
- `nullify fix --create-pr` stops when the server rescues an abandoned pull-request step and moves the run to `cached`. It exits 1 and says that no new pull request was opened. It used to wait for the whole timeout and then say that the run was still going.
- `nullify findings` and the MCP search reject a `--from` or `--to` that is not RFC 3339, plain dates included. The server ignored such a value, so the result was not filtered and the command exited 0.
- `nullify findings --type secrets` and `--type bughunt` sent filter values that the API rejects, and exited 3 with a 400.
- The MCP `type=scpm` search sent `Platform`, which the API accepts but which matches no finding, so it always returned nothing. `--type Platform` now means `scpm`. `--type Unknown` is rejected, because it also matches no finding.
- `nullify findings --type cspm` no longer filters by the repository of the working directory. Cloud findings have no repository, so that result was always empty.
- `nullify findings` rejects a `--limit` of zero or less, an unknown `--type` and an unknown `--status`. Each of these returned a wrong result before. Text after `nullify findings` that is not a subcommand is now an error, so a mistyped verb does not list findings.
- `nullify fix --create-pr` called a route that the API removed. The fix run opens the pull request itself, so the command now waits for that pull request and reports it. `nullify fix` also waits for the fix to end before it reads the diff, and accepts every type with autofix.
- `nullify_fix_finding` no longer calls the removed diff routes for CSPM, SCPM and pentest.
- `nullify fix` reported success for a failed fix. A failed state, a run still going at the timeout, and `--create-pr` with no new pull request now exit non-zero. The output adds `state` and `run_id`. `--create-pr` reports only a pull request that this run opened, never an older one.
- `nullify findings` could list sensitive-data secrets but every verb used the credential routes. `--type secrets_sensitive_data` uses `/secrets/sensitivedata/findings/...`, and each verb accepts the `type` value of a listed row. `--type secrets` still lists both.
- Unallowlisting a secret sends the `unallowlistType` that the API requires, with the value that the dashboard sends.
- MCP allowlist and unallowlist reject an empty reason or an invalid allowlist type before they call the API.

### Moved

These commands keep working. Each prints a deprecation notice on stderr and calls the new route.

| Old command | New command |
|-------------|-------------|
| `nullify api asset-graph list-reachability` | `nullify api context list-reachability` |
| `nullify api asset-graph list-search` | `nullify api context list-search` |
| `nullify api asset-graph list-subgraph` | `nullify api context list-subgraph` |
| `nullify api asset-graph list-summary` | `nullify api context list-asset-graph-summary` |
| `nullify api infrastructure list-graphs` | `nullify api context list-graphs` |
| `nullify api infrastructure list-info` | `nullify api context list-info` |
| `nullify api infrastructure list-summary` | `nullify api context list-infrastructure-graphs-summary` |
| `nullify api infrastructure get-graphs` | `nullify api context get-graphs` |
| `nullify api infrastructure get-download` | `nullify api context get-download` |
| `nullify api infrastructure get-graphs-versions` | `nullify api context get-infrastructure-graphs-versions` |
| `nullify api infrastructure get-graphs-versions-2` | `nullify api context get-infrastructure-graphs-versions-2` |

### Removed

The API no longer serves these routes, so these commands could only return 404. None of the routes is in the service specs of the deployed API.

| Command | Replacement |
|---------|-------------|
| `nullify api admin create-initialize`, `create-uninitialize` | `nullify api admin update-repositories-scan-scope` |
| `nullify api context list-cloud-accounts` | `nullify api context list-asset-inventory` |
| `nullify api context list-cloud-resources`, `list-resources` | `nullify api context list-asset-inventory` |
| `nullify api context list-public-facing` | `nullify api context list-public` |
| `nullify api cspm get-diff` | `nullify api cspm get-state` |
| `nullify api scpm get-diff` | `nullify api scpm get-state` |
| `nullify pentest get-pentest-findings-autofix-cache-diff` | `nullify api dast get-state` |
| `nullify api scpm create-cache-by-id`, `create-create_pr-by-id` | `nullify api scpm create-fix-by-id` |
| `nullify api scpm create-retriage` | `nullify api orchestrator create-retriage`, with a new body |
| `nullify api scpm list-dependencies` | `nullify api scpm create-dependencies-analyze`, `create-batch` |
| `nullify api sca get-sbom` | `nullify sbom get`, `nullify api context get-sboms-repository-latest` |
| `nullify api orchestrator create-complete` | None: the route exists only in a local stack |
| `nullify api manager list-credits`, `create-credits` | None: the credits system is gone |
| `nullify api manager list-customer-questions`, `get-customer-questions`, `delete-customer-questions`, `delete-customer-questions-2`, `delete-questions`, `patch-answers` | `nullify api manager list-action-items` |
| `nullify api manager list-escalations`, `patch-escalations` | `nullify api manager list-action-items` |

These commands called staff-only routes. The API gives a customer token 403 on them, so they could only fail. The published API lists them because they are not marked private at source.

| Command | Route |
|---------|-------|
| `nullify api admin create-approve`, `create-invitation`, `create-renew`, `create-revoke`, `list-operation`, `list-requests` | `/admin/operator/workspace-bootstrap/*` |
| `nullify api admin create-operator-github-tenant-route`, `create-operator-native-tenant-route` | `/admin/operator/{github,native}-tenant/route` |
| `nullify api admin create-operator-external-writes-initialize` | `/admin/operator/external-writes/initialize` |
| `nullify api admin list-package-feeds`, `create-package-feeds` | `/admin/operator/package-feeds` |
| `nullify api admin list-scan-entitlement`, `update-scan-entitlement` | `/admin/operator/scan-entitlement` |
| `nullify api admin list-operator-scan-scope-repositories`, `update-repositories` | `/admin/operator/scan-scope/repositories` |
| `nullify api admin list-operator-tenant-capabilities`, `update-operator-tenant-capabilities` | `/admin/operator/tenant-capabilities` |
| `nullify api context create-cloud-connector-pr-runs-recover-by-id`, `create-waf-allowlist-pr-runs-recover-by-id` | `/context/{cloud-connector,waf-allowlist}-pr/runs/{runId}/recover` |

`nullify api context create-reports` and `get-reports` are removed: the API deleted the legacy SBOM PDF reports. Use `nullify sbom get`.

`ci gate --repo` and `ci report --repo` are deprecated and have no effect. They never narrowed the results; use `--repository-id`.

The MCP tool `list_escalations` is removed. Its route `GET /manager/escalations` is gone from prod (#5596), so the tool only returned errors. Use `list_action_items`, which returns a different schema, so it is not an alias. `spec/mcp-tools.tsv` now locks the MCP tool names, annotations and tool sets.

`nullify pentest` drops `--auth-config` and `--github-repo`. An assessment takes the API schema, credentials and repository from the application's configuration in Nullify, and the local scanner used only the headers in an auth config. Passing either flag fails with an unknown-flag error that names it. Migration: for a local scan, pass each header from the auth config with `--header`. For an assessment, configure the API schema and credentials on the application in Nullify, then run `nullify pentest --app-name <name>`, adding `--target-host <url>` when the application has several deployments.

### Deprecated flags

The API no longer accepts these filters. The flags stay accepted, have no effect and print a notice.

- `nullify api cspm list-scans --region`, `--scan-type`
- `nullify api asset-graph list-reachability --account-id`, `list-subgraph --account-id`
