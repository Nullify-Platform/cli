### Fixed

- `nullify selfhosted github create --replace` on an installed release says that the release still names the earlier GitHub App, prints the `config set` command that gives the release and its sign-in with GitHub the new one, and ends with an error. It does so with `-f` too. Before, it reported success, and the release signed with the id of the earlier App and the key of the new one.
- `github create` ends with an error when a check of the App fails. Before, it ended with exit code 0.
- When `github create --replace` stops after it saved the keys of the new App, its next command leaves out `--replace`. Before, it made one more App on each run.
- `github create --apply` stops before it changes anything when it cannot read the installed release. Before, it went on as if there was no release.
- `github create --values-output` keeps the comments of the values file, removes the installation id of an earlier App, sets the client id of the GitHub sign-in, and replaces the file in one step. It refuses a file that it cannot change before it makes an App.
- `github repair --rotate-webhook-secret` keeps the new webhook secret when the answer of GitHub is lost, and says to run the command again. Before, it put the earlier secret back, which GitHub can have replaced.
