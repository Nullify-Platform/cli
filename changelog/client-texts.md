### Breaking

- `nullify k8s`, an alias of `nullify selfhosted`. Use `nullify selfhosted` or `nullify self-hosted`.

### Added

- `nullify whoami` prints `dashboard_url`, the address of the web app of the host.

### Fixed

- `--github-token` with a self-hosted installation stops before it sends the token and names the token to use: set `NULLIFY_TOKEN` to the token of a service account. The help of the flag says that it takes a GitHub user token.
