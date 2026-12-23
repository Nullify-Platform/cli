### Fixed

- `nullify selfhosted rollback --backup` and `restore --from` no longer print the notices of PostgreSQL, one line for each object that the restore replaces. Before, hundreds of these lines hid the steps.
- `rollback --backup` and `restore --from` say which database of how many they restore, how much of its dump is sent, when PostgreSQL only builds the indexes, and how long each database took. Before, the progress line showed one number that stood still while PostgreSQL built the indexes.
- `maintenance status` shows the right versions of a rollback after an upgrade that stopped early. Before, it could name the target version two times, for example `from 1.2.0 to 1.2.0`.
