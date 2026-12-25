### Fixed

- `nullify selfhosted migrate up --resume` is refused when the upgrade stopped before `helm upgrade`, and names `upgrade --resume`, which runs the migrations itself. Before, it migrated the databases, and the resumed upgrade then took its backup from them, so a rollback put the earlier release on a schema that it does not know.
