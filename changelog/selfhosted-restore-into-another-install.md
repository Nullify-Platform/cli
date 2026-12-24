### Fixed

- `nullify selfhosted restore --from` loads a backup whose tables belong to a role that the PostgreSQL server in the cluster does not have, such as the backup of an install on Amazon Aurora. The owner of the database gets the tables, that owner and the login of the restore get the default privileges, and the output names the role.
- For an external database of an installed release, `restore --from` asks the server first whether it can take the backup, and stops before it changes anything when it cannot.
- When the load of a database fails, `restore` and `rollback` stop at once with the error of PostgreSQL. They could wait up to 30 minutes and print that PostgreSQL loads the last rows.
- `restore --from` into another namespace no longer brings the certificates of the bundled Temporal, PostgreSQL and object store with it, because they name the old namespace. The install makes new ones.
- `restore --rehearsal -f` refuses values files that change a setting which the licence decides, such as `billing.mode`, already in the preview.
