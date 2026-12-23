### Fixed

- `nullify selfhosted upgrade`, `rollback`, `restore`, `config set` and the other commands that change the release work with Helm 4 when Helm 4 also installed the release. Before, Helm 4 stopped with `conflict occurred while applying object ... .spec.replicas`, the automatic rollback failed in the same way, and the release stayed in maintenance mode. If an earlier CLI left your release in that state, run `nullify selfhosted upgrade --resume --apply` with this version. When you run `helm upgrade` or `helm rollback` by hand with Helm 4, add `--server-side=false`.
