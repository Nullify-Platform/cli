### Added

- `nullify update --version v1.2.3` installs the release that you name, also when it is older.
- `install.sh --base-url` and `NULLIFY_CLI_DOWNLOAD_URL` install the CLI from an internal copy of the releases. They need https and `--version`; the checksum and signature checks stay.

### Changed

- With a self-hosted host, `nullify update` and the automatic updates install the CLI version that the installation ships, not the newest public release. They never go back to an older version by themselves. `nullify update` says when a newer public release exists.
- When a self-hosted installation does not have an operation, because the CLI is newer than the installation, the error names the CLI version to install.
