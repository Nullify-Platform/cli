### Changed

- `nullify selfhosted config set`, `config unset`, `integrations create` and `sso create` hold the maintenance lock while they apply a change. An upgrade, a backup or another change that starts at the same time stops and names the run that holds the lock. Before, the rollback of a failed change could undo the change of another run, which then reported success.
- When somebody else changed the release after the command read it, the command stops before its first change and says to run it again.

### Fixed

- Ctrl-C in one of these commands puts the earlier values back and names the next command. Before, the command ended with no message, and the release kept the change half applied.
- After a failed change, the CLI waits at most 10 minutes for a rollback to a revision whose workloads were not ready before the change. Before, it waited the full `--timeout`, 45 minutes by default.
