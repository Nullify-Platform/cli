### Fixed

- `selfhosted config set` and `integrations setup` restart the Deployments on the next run when an earlier run wrote the new keys and then failed or stopped before the restart. Before, the next run said that nothing changed, and the Pods kept the old keys. The Secret has the annotation `nullify.io/unread-keys` until the restart ends.
