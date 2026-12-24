### Added

- `nullify selfhosted doctor` and the preflight of `install` have a `sandbox capacity` row. It fails when no node can take the sandbox that most repositories need (4 CPU and 16 GiB of memory), and warns when no node can take the larger ones, with the repositories that need them. On `upgrade` and `config set` the row only warns, and also when a node autoscaler can add larger nodes.
