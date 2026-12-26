### Added

- `nullify org list`, `nullify org use` and `--org` work with several organizations of a self-hosted installation. The CLI keeps one login for each organization, and `nullify auth logout --org <name>` removes one of them.

### Changed

- The CLI saves the new refresh token when the server gives one, so a sign-in stays valid for longer.

### Fixed

- A sign-in that the server or the identity provider refuses ends at once and says why. Before, the CLI waited for 10 minutes.
