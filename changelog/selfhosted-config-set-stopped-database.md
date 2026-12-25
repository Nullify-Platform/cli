### Changed

- `nullify selfhosted upgrade --version <version>` without an OCI chart stops and says what to use instead. Before, it ignored the option and took the newest release.

### Fixed

- `nullify selfhosted config set` can repair the PostgreSQL of the release when a wrong setting stopped it. A change that gives this database new settings goes on while the database is not ready, and warns that no backup can be made. When a later step fails, the release keeps the new settings and does not go back to the ones that stopped the database. Before, it stopped because it could not read the migrations. When another change stops for this reason, the error names the command that repairs the database.
- `nullify selfhosted config set` applies the same values again when helm did not complete the last revision. When helm completed it and the PostgreSQL of the release is stopped, the command stops and names the commands that repair it. Before, it said in both cases that there were no setting changes and ended with exit code 0.
