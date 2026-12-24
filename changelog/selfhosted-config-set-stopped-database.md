### Changed

- `nullify selfhosted upgrade --version <version>` without an OCI chart stops and names `--to <version>`. Before, it ignored the option and took the newest release.

### Fixed

- `nullify selfhosted config set` can repair the PostgreSQL of the release when a wrong setting stopped it. A change that gives this database new settings goes on while the database is not ready, and warns that no backup can be made. Before, it stopped because it could not read the migrations. When another change stops for this reason, the error names the command that repairs the database.
