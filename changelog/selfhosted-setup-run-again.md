### Breaking

- The current install profile no longer applies to a command whose `--kube-context` (or `$K8S_CONTEXT`) names another context, and `nullify selfhosted setup` uses only the profile of `--install` or `$NULLIFY_SELFHOSTED_INSTALL`. Before, the namespace, the release, the API address and the air gap of the current profile could apply to another cluster. Give `--namespace` and `--release`, or select the profile with `--install`.
- `nullify selfhosted setup` with an external PostgreSQL and `--postgres-provision false` needs `--postgres-master-password`, or `--postgres-databases-exist` when you made the databases and the roles. Before, only IAM sign-in had this check, and the install stopped at the migrations.

### Added

- `nullify selfhosted setup --backup-recipient <cert.pem>` keeps the certificate of your own key pair for the backups, and makes no private key on the machine that runs setup.
- `nullify selfhosted setup` keeps its answers, without the secrets, in a private file until the install starts. A run after a preview or a failed check does not ask them again. On a terminal, a preview without a failed check offers to go on with the install.

### Changed

- `nullify selfhosted setup --apply` on a finished install installs a newer licence of `--license`. Before, it reported success and did not install it. A flag whose value differs from the release is now an error that names the command which changes it.
- Every run that ends `nullify selfhosted setup` names the private backup key and the machine that has it (`backupKey` and `backupKeyHost` in the JSON output), also when another machine made the key.

### Fixed

- `nullify selfhosted setup` that runs again uses changed answers and corrected secrets: it names the values that differ, writes the changed keys to the Secrets that it made, and repeats the steps that depend on them. Before, it ignored them.
- `nullify selfhosted setup` that runs again makes a new registry login. Before, a run more than one hour later used an expired login, and the preflight could not pull its image. The fix of such a pull now names `nullify selfhosted registry pull-secret refresh`.
- `nullify selfhosted setup` saves one install profile for each cluster, namespace and release. Before, a second install on the same context, or a context with a long name, could replace the profile of the first one.
