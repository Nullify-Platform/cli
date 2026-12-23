### Fixed

- When an upgrade or a rollback is killed while it starts the workloads again, `maintenance status` and `health` report workloads and CronJobs that stay stopped, and name the command that starts them. Before, they could report that no operation is open.
- After an upgrade with `--chart`, the printed resume command has the `--chart` that the resume needs. The resume keeps `--allow-downgrade` and `--allow-data-store-change` of the first run.
- A rollback or a restore that did not finish prints the full command that continues it: the backup, and for a restore also flags such as `--secrets-key`, `--chart`, `--rehearsal` and `-f`. The printed commands say how to confirm them, also without a terminal.
