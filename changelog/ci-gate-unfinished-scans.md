### Breaking

- `nullify ci gate --type <scanner>` no longer passes when that scanner is on for the repository but never finished a scan of it. Before, the gate found no findings, printed `Gate passed` and exited 0. Now it exits 4 and names the scanner. Without `--type`, the gate exits 4 only when no scanner has finished a scan. If your pipeline now fails with this message, wait for the first scan to finish, or run the `nullify scan runs` command in the message to see why it did not. A token that is limited to teams cannot see the scan state of a scanner without findings of its teams, so the gate then still passes, and says so: use a token with full access for this check.
- `nullify ci report` exits 4 when no scanner has finished a scan of the repository. Before, it wrote a report without findings.

### Fixed

- `nullify ci gate` and the markdown report of `nullify ci report` name each scanner that is on but never finished a scan of the repository, in the line `Not scanned, so not covered`. The report now also names there the scanners that do not run on the repository. When the server does not show the token whether a scanner finished, as for a team-limited token whose teams have no findings of that scanner, both commands say so. A SARIF report gives the same as a warning on stderr.
