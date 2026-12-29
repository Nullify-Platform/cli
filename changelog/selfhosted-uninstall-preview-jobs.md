### Fixed

- The preview of `nullify selfhosted uninstall` without `--purge` says that running scans end, and names the namespaces whose task Jobs the uninstall deletes. It lists only the finished Jobs of these namespaces as kept. Before, it listed the task Jobs that still run as deleted and, in a namespace that the release did not create, all Jobs of the release as kept.
