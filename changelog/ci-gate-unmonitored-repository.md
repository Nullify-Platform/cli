### Breaking

- `nullify ci gate` no longer passes for a repository that Nullify does not monitor. Before, when the repository came from the variables of the CI system or from a numeric or UUID `--repository-id`, the gate did not check that Nullify knows the repository. It found no findings, printed `Gate passed` and exited 0. Now it exits 4 and says what to do. The same is true for a repository that a team-limited token cannot see, and for one that Nullify no longer scans, also when it still has old findings. If your pipeline now fails with this message, connect the repository and turn on its scanning in Nullify.
- `nullify ci report` exits 4 for such a repository. Before, it wrote a report without findings and exited 0. One case still gives a report: when a team-limited token cannot see the repository, but its teams have findings there. The report then lists those findings and says that it is not complete. This needs the ID of the repository at its git provider: with an `owner/name`, the report exits 4.
- `nullify ci gate` and `nullify ci report` need the `config:read` permission to check the repository. Every built-in role has it. Add it to a service account that has its own list of permissions.

### Changed

- `nullify ci gate` and `nullify ci report` exit 4 in place of 1 for an `owner/name`, Nullify ID or git remote that is not a monitored repository, because 1 means that the gate found findings.
- A gate for only `pentest`, `bughunt` or `cspm` does not look the repository up, because those findings do not belong to one.

### Fixed

- `nullify ci gate` and `nullify ci report` accept an `owner/name` or git remote of each repository that Nullify scans, also when it is archived or scanned only for secrets, as they do for its ID.
- `nullify ci gate` and `nullify ci report` warn when the result does not cover everything: some types of findings are not scanned, the token is limited to its teams (findings that belong to other teams are not counted, so use a token with full access for a complete gate), or the server shows no finished scan of the default branch. A gate that passes names the scanners that do not run on the repository.
