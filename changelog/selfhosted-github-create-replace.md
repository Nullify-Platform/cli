### Fixed

- `nullify selfhosted github create --replace` on an installed release says that the release still names the earlier GitHub App, prints the `config set` command that gives it the new one, and ends with exit code 12. Before, it reported success, and the release signed with the id of the earlier App and the key of the new one.
- `github create` ends with exit code 12 when a check of the App fails. Before, it ended with exit code 0.
- When nobody installed a new App in time, the next command of `github create --replace` leaves out `--replace`. Before, it made one more App on each run.
- `github create --apply` stops before it changes anything when it cannot read the installed release. Before, it went on as if there was no release.
- `github create --values-output` keeps the comments of the values file, removes the installation id of an earlier App, and replaces the file in one step.
- `github repair --rotate-webhook-secret` keeps the new webhook secret when the answer of GitHub is lost, and says to run the command again. Before, it put the earlier secret back, which GitHub can have replaced.
