### Fixed

- After `nullify selfhosted migrate up`, an `upgrade --resume` that stops before `helm upgrade` keeps the workloads stopped and names the commands that finish or revert the upgrade. Before, it started the earlier release on the migrated databases. A `migrate up` that is killed while it runs counts too, and `nullify selfhosted maintenance off --force` refuses to start the earlier release then.
- `nullify selfhosted license install` does not change a release whose last upgrade to another chart version did not finish. It stores the licence and says how to finish that upgrade. Before, it upgraded the release on the chart of the unfinished upgrade.
- `nullify selfhosted uninstall` renews the maintenance lock while it runs, and stops when another run takes the lock. When it stops before it removes the release, an upgrade that failed earlier can still be finished or reverted. Before, the uninstall closed the record of that upgrade first.
