### Added

- `nullify auth login`, `nullify auth switch --host`, `nullify init` and `nullify integrate` save the file of `--ca-bundle` or `NULLIFY_CA_BUNDLE` with the host. Editors, agent hooks, the MCP server and the daemon then trust it without the environment of your shell. A saved file that does not exist is an error that names the file.
- The managed settings have `caBundle`: the PEM file of extra certificate authorities for each device of a fleet.

### Changed

- `nullify integrate` no longer writes `--ca-bundle` into the configurations that only you read, because the CLI finds the saved file.

### Fixed

- Downloads of managed tools use `HTTPS_PROXY` and the extra certificate authorities of the CLI, and a failed download says why. Before, they ignored both.
