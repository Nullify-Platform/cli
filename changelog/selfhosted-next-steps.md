### Fixed

- `nullify selfhosted upgrade --resume` runs the helm upgrade and the checks again when the workloads were stopped after the helm upgrade, for example with `maintenance on`. Before, it only repeated the checks, which cannot pass while nothing runs.
- A resume that runs the helm upgrade runs the migrations again, also with a database in the cluster. So does the helm command after `migrate reset-runtime` that ends a failed upgrade.
- After an upgrade that stopped before the helm upgrade, the CLI does not offer `rollback --backup` any more, because the backup can be incomplete and the release did not change. It names the command that starts the workloads again.
- `nullify selfhosted rollback --backup` works after an upgrade that ran the migrations and stopped before helm made a new revision. Before, it refused with "nothing to roll back".
- The CLI warns when the command that ends a failed upgrade starts the workloads on databases that can be half migrated.
- `nullify selfhosted secrets rotate job-token-key` says correctly when the open web sessions end.
