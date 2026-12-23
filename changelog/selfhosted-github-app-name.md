### Changed

- `nullify selfhosted github create` and `setup --github-create` name the GitHub App "Nullify" and the organization, for example `Nullify acme`. On a personal account it is "Nullify" and the domain. Before, they proposed "Nullify" to everybody, but GitHub accepts each App name only once. The page and the terminal now say what to do when GitHub refuses the name. An App that exists keeps its name.

### Added

- `nullify selfhosted setup --github-app-name <name>` names the App that `--github-create` makes. `github create` already has `--name` for this.
