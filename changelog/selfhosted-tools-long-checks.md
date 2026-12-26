### Changed

- The `config_set` action of the self-hosted MCP tools takes `settings`, a list, in place of `setting`.
- The `selfhosted` tool set has `selfhosted_apply_status`.

### Added

- `selfhosted_doctor` takes `no_pods` and `in_cluster`.

### Fixed

- The self-hosted MCP tools and the chat can plan a repair, such as a rollback or a licence install, when the installation is not healthy. The plan names the failed checks.
- A long `selfhosted_doctor` or `selfhosted_health` report keeps its failed checks.
- A check or a plan that takes longer than 45 seconds goes on in the background and returns an `operation_id`.
