### Fixed

- `nullify selfhosted upgrade --resume` after `nullify selfhosted migrate up --resume` keeps the backup from before the migrations. When the upgrade had stopped before `helm upgrade`, it made a new backup of the migrated databases and used that one for a rollback, which put the earlier release on a schema that it does not know.
