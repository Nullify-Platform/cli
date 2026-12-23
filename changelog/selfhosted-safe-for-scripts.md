### Breaking

- `nullify pentest --local` is removed, with `--spec-path`, `--header`, `--image-label`, `--force-pull` and `--use-host-network`. The CLI no longer runs a scanner in Docker on this machine. Request a hosted pentest of the application instead: `nullify pentest --app-name <name>`, with `--target-host` when it has more than one deployment. Passing `--local` fails with `unknown flag: --local` and exit code 1.
- `nullify selfhosted upgrade`, `maintenance on` and `backup --quiesce` refuse while the first vulnerability data import runs, because they stop it and its unfinished sources start again. `--stop-vulnerability-import` accepts that.
- Every flag of `nullify selfhosted` that takes a secret takes only `file:<path>` or `env:<variable>`. A value on the command line is refused, because it stays in the shell history, the process list and the transcript of an assistant.
- `nullify selfhosted` has exit codes for the kind of failure: 2 sign-in or licence, 3 no answer, 4 usage, 5 a confirmation or a step of a person, 6 another operation. Before, most failures had code 1. `nullify selfhosted --help` lists them. `version` and `registry status` now fail when the cluster does not answer.
- `nullify selfhosted` reads a confirmation only from a terminal. Without one it stops at once and names the flag.
- `nullify selfhosted config show`, `config render` and the changed lines of `config diff` and `config set` mask credentials. `--reveal` prints them for `show` and `render`. `config show <key> --output json` has `value` and no longer all `values`.
- The `restore` and `rollback` changes of the `selfhosted-write` MCP tools need `confirm_release` with the value that the preview of the plan prints.
- The text report of `nullify selfhosted doctor` and `health` is no longer a table with the columns CHECK, STATUS, DETAIL and FIX: each check has its status and name on one line, and its detail and its fix on lines of their own. Scripts read `--output json`, which did not change its checks.

### Added

- `nullify selfhosted secrets init` and `upgrade` make the password of the role that owns the sign-in sessions of Dex, and `setup` puts it in the Secret of an external PostgreSQL (`--postgres-dex-password` when you make the roles yourself). `doctor` and the upgrade preflight fail when your own database Secret lacks it, before anything changes. The package firewall gateway role gets its password too.

### Fixed

- `nullify selfhosted restore` of an installed release makes a database that does not exist. When the owner role of the release cannot make it, the preview and the restore stop before any change and print the commands for an administrator. The JSON of the preview has `missingDatabases`. `restore --stamp`, which runs the restore Job of the chart, does not make a database.
- The JSON of `nullify selfhosted` has `errorCode`, `retrySafe` and `nextCommand` on a failure, and a wrong command or flag also gives JSON. A mistyped command or flag gives one line with the nearest name.
- Each command that `nullify selfhosted` prints, also those for kubectl and helm, names the cluster, the namespace and the release of the command that printed it.
- `setup`, `doctor` and the check before an upgrade look at every volume of the release: its StorageClass, its driver and its zones. They name the volume, the cause and the value to set, before anything changes.
- A wait says at once what it waits for and for how long, and ends early with the cause when a Pod cannot start. A longer `--timeout` also gives a Pod longer to get a node. A backup, migration or restore Job whose wait ended this way is deleted, so that it does not start later.
- `nullify selfhosted guide` prints how an AI assistant or a script operates an install.
- `nullify selfhosted images mirror` copies every image of a release that pins two versions of one image, and stops when the offline bundle lacks one.
- `doctor` and the previews name the objects without a namespace that belong to another release of the cluster. `setup` and `uninstall` list the ones that they make or leave.
- The preview of `setup` prints the addresses, the callback URL and what setup makes also when a check fails. Each check has its detail and its fix on their own lines.
- `backup` encrypts to the certificate that setup made when `--recipient` is absent.
- `uninstall --purge` stops before any change when the purge script of the chart needs Helm 3 and the machine has Helm 4.
- `setup` takes `y` and `n`, and `--alert-receiver` works.
- `logs` takes the name of a CronJob and shows its last run. `update notes` on the newest release ends with exit code 0.
- `setup` does not ask for the keys of a Secret that exists.
- `doctor`, `health` and `github verify` check the webhook of the GitHub App in relay mode too: GitHub records events only while the App has an active webhook with a URL.
- `setup` reads the ACM certificates for an AWS load balancer and names each host that none covers. It reads the rules of the sandbox security group instead of guessing them.
- `nullify selfhosted logs` and the printed Job logs mask credentials.
- `doctor --in-cluster` downloads a signed object store URL from a workload Pod, a task Job Pod and a sandbox Pod, and fails for each kind that cannot reach the object store.
- `nullify selfhosted config set --anthropic-api-key`, `--fireworks-api-key` and `--ai-gateway-api-key` write to the Secret and key that `ai.providers` names. Before, they always wrote to Secret `nullify-ai` and reported a rotated key, also when the release read another Secret and kept the old key. A flag for a provider that reads no API key is refused.
- `nullify selfhosted images mirror` gets a new registry login before the present one ends, and once when the registry refuses a read with HTTP 401 or 403, so a copy can take longer than one login lives. It then checks that the target registry has the digest of each copied image.
- `nullify selfhosted uninstall` no longer says that it kept a namespace that does not exist.
- `nullify selfhosted config set` with a new AI provider key gives the Secret its earlier key again when the upgrade or the restart fails, and restores the Secrets before the helm rollback, so the Pods of the rollback read the earlier keys.
- `nullify selfhosted health` and `doctor` no longer print a progress line of the first vulnerability data import as the cause of its failure. They say when the container ran out of memory or was stopped from outside, and when its log ends without an error.
- `nullify selfhosted upgrade --resume` finds a backup folder that the first run got as a relative path, also from another folder.
