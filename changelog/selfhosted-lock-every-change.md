### Fixed

- `nullify selfhosted` commands that change the release take the maintenance lock, so no upgrade, rollback or restore starts while they run: `license install` when it applies new settings, `license request --apply` when it makes the install identity, `secrets init --apply`, `github repair --rotate-webhook-secret --apply`, `migrate backfill --apply`, `vulndata import --apply`, `doctor --fix --apply` and `doctor --drain-workers`. Before, some of them only looked at the lock when they started, and the others did not. They stop with exit code 6 while another run holds the lock.
- `upgrade` after an automatic rollback, and `rollback`, take the lock again when they apply the licence settings to the earlier revision.
- `license install` that Ctrl-C stops in `helm upgrade` marks its revision failed, and the same command then completes. A second run on a revision that helm left pending no longer reports success without a change.
- `migrate reset-runtime --apply` after a failed upgrade holds the lock, so no `upgrade --resume` starts while it works.
- `vulndata import --apply` and `migrate backfill --apply` hold the lock only while they start their Job, not while the Job runs.
- After a failed upgrade and in a maintenance window, `doctor --fix --apply`, `doctor --drain-workers` and `github repair --rotate-webhook-secret --apply` still work, because they can remove the cause of the failure. After a failed restore or rollback they stop and name the command that continues it.
- When a command stops because of the lock, it says whether the run that holds the lock still renews it, and which command comes next.
- `license pull-secret --apply`, `registry pull-secret refresh --apply` and the licence and image pull fixes of `doctor` still work during an open or failed operation, because an upgrade can need them to continue.
