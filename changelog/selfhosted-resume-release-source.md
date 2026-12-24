### Fixed

- When `nullify selfhosted upgrade` stops, the printed `upgrade --resume --apply` command now repeats the `--dist-url`, `--license`, `--release-cache` and `--release-key-file` that you gave. Before, it left them out, and the printed command could fail because it did not find the release.
