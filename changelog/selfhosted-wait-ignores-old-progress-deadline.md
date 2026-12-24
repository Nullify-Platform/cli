### Fixed

- `nullify selfhosted config set`, `upgrade`, `rollback`, `restore` and `maintenance off` no longer fail at once, and roll back a good change, because a Deployment was over its progress deadline before the change. The CLI gives such a Deployment the normal wait time. A Deployment that misses its deadline because of the change still stops the wait.
