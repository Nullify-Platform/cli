### Added

- The MCP tool `nullify_get_file_context` (in the `default`, `default-write`, `dev`, `sec` and `all` sets) answers what applies to a file before an agent edits it: its open findings, what Nullify remembers about it, the written rules of the organization and of the owning teams, its owners and its project. It names each part that it could not read.
- The MCP tool `nullify_request_package_exception` (in the `default-write` and `all` sets) asks the security team for an exception for a refused package, as `nullify packages request` does.
- The MCP prompt `review-local-change` reviews the uncommitted change.
- `nullify mcp serve` sends instructions that tell an AI tool when to use each tool while it writes code.

### Changed

- The default tool set of `nullify mcp serve` also has `nullify_check_package` and `nullify_scan_diff_security`. Before, only `dev`, `sec` and `all` had them.
- `nullify_check_package` returns a verdict (`allow`, `warn`, `unknown` or `deny`), the next step and, for a refused version, the nearest version that the policy allows among the versions the organization already uses. A check that could not run is `unknown`, and a version range is an error. Before, the tool returned the raw policy answer.
- `nullify_get_ways_of_working` and the `nullify://standing-rules` resource return the written rules of the organization and of its teams, and name each part that could not be read. Before, they returned the organization profile and the automation switches in place of the written rules, and left out a part that failed without a message.

### Fixed

- `nullify_scan_diff_security` also scans new files for unsafe code, and names each part that it could not scan. Before, it scanned new files only for secrets, and a code scan that failed looked like a clean one.
- The MCP prompt `fix-critical-findings` works with a tool set that has no fix tool. Before, it named `nullify_fix_finding`, which the default set does not have.
- `nullify_get_ground_rules` says that it returns the switches of Nullify's own automation, not rules for code.
- The result of every MCP tool and resource has its secrets withheld and is at most 256 KiB, with a note when it is cut. Before, only some tools withheld secrets.
- Every read-only MCP tool says that a repeated call is safe, and `list_organizations` no longer says that it is destructive.
