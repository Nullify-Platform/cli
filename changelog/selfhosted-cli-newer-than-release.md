### Fixed

- When the CLI is too new for a self-hosted release, `nullify selfhosted` now says so and gives the command that installs a version that operates the release, for example `nullify update --version v1.2.3`, and how to keep automatic updates from replacing it. Before, it told you to update a CLI that was already the newest.
- `nullify selfhosted version --host` and `nullify selfhosted release download` now also say when the CLI cannot read the facts schema of the release.
