### Fixed

- The preview of `nullify selfhosted restore --from` refuses a backup of another release name, as `--apply` does, and both name the `--release` to use. The refusal is now the error `invalid-option` (exit code 4). It said before that the folder is not a backup.
- The preview of `nullify selfhosted rollback` names the Jobs of the release that did not finish, such as a running migration or import, and counts those of scans and tasks. The rollback stops and deletes them first.
- A command that stops because a hook Job of an interrupted helm command still works, such as `upgrade --resume`, gives itself as the next command (or its preview, when it needs a new confirmation), not `doctor --fix`, which stops for the same reason. A command that stops because a migration runs points to `logs migrate`, not to `migrate status`, which must wait too.
