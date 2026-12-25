### Added

- `nullify selfhosted health` and `nullify selfhosted doctor` have the row `sandbox starts`. It warns when the installation refuses its sandboxes, because it cannot prove their isolation, and gives the time of the first refusal and the reason. Before, nothing in these commands showed it, and dependency scans did not finish. The row is good again after a sandbox starts. The release must record refused sandboxes; an earlier release has no such warning.
