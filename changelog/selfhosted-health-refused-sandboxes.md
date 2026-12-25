### Added

- `nullify selfhosted health` and `nullify selfhosted doctor` have the row `sandbox starts`. It warns while the installation refuses any kind of sandbox, because it cannot prove its isolation. It names the kind, such as the dependency scan of a repository, the time of the first refusal and the reason. Before, nothing in these commands showed it, and that work did not finish. A kind is good again after a sandbox of that kind starts. The release must record refused sandboxes; an earlier release has no such warning.
