### Fixed

- `nullify status`, the `get_metrics_overview`, `get_metrics_over_time` and `get_security_trends` tools and the `nullify://posture` resource of the local MCP server count the same findings as the dashboard Overview. Before, they also counted code, dependency, container and supply-chain findings that only a pull request scan found, and the MCP counts left out archived findings. Open counts can now be lower: an organization with 100 open findings from pushed code and 15 from pull requests shows 100, not 115.
- The `get_security_posture_summary` tool counts a finding as open when the dashboard does. Before, it also counted a fixed finding that the latest scan still reported.
- The help of `nullify findings` and the descriptions of the MCP search tools say that findings whose triage has not finished or has failed are listed too. Before, they said that such findings were left out.
