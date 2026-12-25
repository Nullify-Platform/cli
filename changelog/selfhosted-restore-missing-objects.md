### Changed

- `nullify selfhosted restore` into a namespace without a release names each Secret and ConfigMap that the release cannot start without and that is neither in the backup nor in the namespace, such as the Secret of the sign-in connectors, with the command that makes it. The preview lists them, and `--apply` stops before it changes anything. Before, the restore started and failed 10 minutes later.
