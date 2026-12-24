### Fixed

- `nullify selfhosted upgrade --resume` on an unfinished rollback, restore, backup or maintenance window names the command that continues or ends it. Before, it only said that the unfinished operation is not an upgrade. The exit code is now 6, as for every operation that stopped before its end.
- The next command after a `--resume` that has nothing to resume is `nullify selfhosted maintenance status`, and its error code is `nothing-to-resume`. Before, they were `nullify selfhosted doctor` and `failed`.
- A rollback or restore that stopped before it changed the release, and whose workloads did not start again, no longer says that `nullify selfhosted maintenance off --apply --force` replaces the databases. That command only starts the workloads.
