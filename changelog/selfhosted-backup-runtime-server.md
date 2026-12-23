### Fixed

- `nullify selfhosted backup verify` warns when the installation has a separate runtime database (`postgresql.external.hosts.runtime`), which the backup does not hold. Before, such a backup passed without a word. It works for the backups that you already have, also with `--offline`.
- `nullify selfhosted backup`, `restore` and `rollback` say that this database has the key rings of a key rotation (`advanced.keys.rings`), and that you need a provider snapshot or a `pg_dump` of it together with the backup. Without the rings, nobody can read the credentials that they encrypt.
