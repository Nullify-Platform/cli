### Fixed

- When an upgrade that changed nothing ends before it starts the workloads again, `maintenance status` and `health` report the stopped workloads and name the command that starts them. Before, they reported that no operation is open.
- After an upgrade with `--chart`, the printed resume command has the `--chart` that the resume needs.
- A rollback or a restore that did not finish prints the full command that continues it, with the backup. The printed commands say how to confirm them, also without a terminal.
