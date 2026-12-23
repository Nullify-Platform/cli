### Breaking

- `nullify ci gate` no longer passes for a repository that Nullify does not monitor. Before, when the repository came from the variables of the CI system or from a numeric or UUID `--repository-id`, the gate did not check that Nullify knows the repository. It found no findings, printed `Gate passed` and exited 0. Now it exits 4 and says what to do. The same is true for a repository that a team-limited token cannot see. If your pipeline now fails with this message, connect the repository and turn on its scanning in Nullify. A gate for only `pentest`, `bughunt` or `cspm` does not need the repository and is not changed.
- `nullify ci gate` and `nullify ci report` need the `config:read` permission to check the repository. Every built-in role has it. Add it to a service account that has its own list of permissions.

### Changed

- `nullify ci gate` and `nullify ci report` exit 4 in place of 1 for an `owner/name`, Nullify ID or git remote that is not a monitored repository, because 1 means that the gate found findings.

### Fixed

- `nullify ci report` says that the repository is not monitored in place of a report without findings.
- `nullify ci gate` and `nullify ci report` warn when Nullify scans the repository for only some types of findings, and when the server shows no finished scan of its default branch.
