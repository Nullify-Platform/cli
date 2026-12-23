### Fixed

- `nullify selfhosted health` and `diagnose` say that they were interrupted after Ctrl-C and no longer show the checks that the signal stopped as failed. `health --watch` ends without an error.
- `nullify selfhosted backup` without `--apply` refuses what the backup itself refuses for the values of the release, for example `--in-cluster` on a release without a scheduled backup.
