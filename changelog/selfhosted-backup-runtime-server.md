### Fixed

- `nullify selfhosted backup verify` warns when the installation has a separate runtime database (`postgresql.external.hosts.runtime`), which the backup does not hold, and prints the `pg_dump` command for it. Before, such a backup passed without a word. It works for the backups that you already have, also with `--offline`.
- `nullify selfhosted backup`, `restore` and `rollback` say that this database has the key rings of a key rotation (`advanced.keys.rings`). Without the rings, nobody can read the credentials that they encrypt. Load the dump only into a new runtime server, never in a normal rollback.
