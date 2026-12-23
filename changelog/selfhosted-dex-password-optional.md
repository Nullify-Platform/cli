### Fixed

- An install or upgrade no longer stops when your own database Secret has no key `nullify_dex-password`. Dex runs without it and keeps its sessions in memory, so people sign in again after each restart of Dex. The CLI and `nullify selfhosted doctor` warn about it and print the command that adds the key.
