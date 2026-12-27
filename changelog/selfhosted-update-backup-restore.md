### Breaking

- The CLI reads only releases with facts schema 3.
- A file of `--release-key-file` needs the header `Purpose: release` or `Purpose: vuln-data` in each `PUBLIC KEY` block. A signature counts only for the purpose of its key.
- `nullify selfhosted release download --bundle` needs `--arch amd64` or `--arch arm64`. There is one offline bundle for each architecture, and `bundle import` refuses a bundle without its architecture.
- `nullify selfhosted license install` has no `--revocations`. The order of two licences is their issue time and then their id.
- `nullify selfhosted license usage export` prints the credits, `from`, `to` and `microcredits` in place of `totalUsdMicros` and `platformMicrocredits`. Without `--from` and `--to` it covers every complete day of the installed licence. Before, it covered the previous month.

### Added

- `nullify selfhosted license scope export` writes the repositories of the install and their chosen directories to a file for Nullify. `license install` warns when the install has none of the repositories of the licence.
- `nullify selfhosted keys rotate <purpose>` gives the stored credentials a new encryption key version, step by step. A run that stops prints the command that continues it.
- `nullify selfhosted release sbom <version>` writes the software bills of materials, the image scan report and the licence notices of a release.
- `nullify selfhosted license values` and `config validate --gitops` help a release that Argo CD or Flux syncs. The commands that change a release say what to change in Git.
- `nullify selfhosted restore --point-in-time`, `restore --sync-off`, `backup list --in-cluster`, `backup verify --stamp`, `rollback --stamp` and `upgrade --backup-in-cluster`, `--move-object-store`, `--accept-required-actions` and `--stop-running-work`.
- The commands run in a Pod without a kubeconfig, with the ServiceAccount of the Pod. A command that changes the cluster needs `--kube-context in-cluster`.
- `nullify selfhosted images mirror` also copies the chart of the Kubernetes collector.
- `nullify selfhosted update check` shows the last day of support of the installed release when it is known.

### Changed

- Local database backups save the key rings of a separate runtime server in `runtime-params.dump`. Keep it with the other backup files.

- The CLI pulls from the registry of the licence region when the signed release names it, and refuses a registry that the release does not name. A licence of another region changes the registry in the same upgrade.
- `nullify selfhosted secrets init`, `doctor` and the preflight fail when your own database Secret has no password for the role of Dex, and print the commands that add it.
- `nullify selfhosted upgrade` and `maintenance on` stop before a change when scans or tasks run.
- `nullify selfhosted doctor --in-cluster` and `restore` report how many of the newest files are missing in the object store.

### Fixed

- A licence with your own AI keys and one allowed AI mode now sets that mode during setup and renewal. Before, the CLI let you pick a mode that the server would refuse.
- `nullify selfhosted backup verify --offline` now rejects missing or empty database dumps listed in the backup. Previously it could report success after an incomplete copy. You can still recover key Secrets with `restore --secrets-only`.
- `nullify selfhosted bundle import` checks the free disk space first, runs once at a time, and removes what a stopped import left. Before, a killed import left its files in the release cache.
- The fix for the Terraform module of an install names the variables file and the cluster manifest. Without the variables file, the plan removes resources.
- A restore or a rollback also stops the GitHub delivery poller and the source control relay, which use the database.
- A restore that replaces or makes the vulnerability database also starts the import of the vulnerability data again. Before, an import that had finished stayed suspended and the database stayed empty.
- The refusal to stop a running first vulnerability data import says that the Red Hat source continues from its last checkpoint, and `nullify selfhosted health` shows how much that source has read.
