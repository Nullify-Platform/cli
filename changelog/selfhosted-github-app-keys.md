### Fixed

- `selfhosted github create` and `setup` check that the cluster accepts the Secret of the GitHub App before they register the App, and make the release namespace when it is missing. When the write fails after all, they save the keys to a new file that only you can read, and print its path and the command that uses it. Before, the keys were lost.
- `selfhosted github create` writes `--values-output` and prints the App before it waits for the installation.
- The link that installs the App is right for GitHub Enterprise Server.
