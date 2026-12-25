### Fixed

- Ctrl-C or a signal now stops `nullify selfhosted install`, `setup`, `backup` and `upgrade --no-maintenance` in order, from their first change on. The command removes its toolbox Pods and temporary files, says what can be left and names the next command. Before, it ended at once: a `backup` left a hidden folder that the next run refused, and `helm` left the release as `pending`.
- `nullify selfhosted rollback` without `--timeout` waits at most 10 minutes for a revision that helm recorded as failed. Before, it waited 45 minutes for workloads that never became ready.
- The automatic helm rollback of a failed `nullify selfhosted upgrade` keeps the maintenance lock while it runs. Before, the lock could expire and let another command change the release at the same time.
