### Fixed

- `nullify selfhosted setup` and `install` stop before they change anything when the values enable a source control system that the licence does not allow. The error has the words of the server and names the providers that the licence allows. Before, the licence row said PASS, and the installation refused the connection later in the web app. The `licence` row of `setup` now names the allowed providers.
- `nullify selfhosted doctor` and the checks of `upgrade` warn about a source control system that the installed licence does not allow. Existing connections stop new scans and refuse new repositories while stored findings remain, so the warning does not stop an upgrade.
- `nullify selfhosted config validate --license` fails for the same reason, with the same words. Before, it said that no value conflicts with the licence. It does not read a `--set` key with a list index, such as `advanced.tenants[0].provider`.
