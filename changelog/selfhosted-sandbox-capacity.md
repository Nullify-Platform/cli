### Added

- `nullify selfhosted doctor` and the preflight of `install` have a `sandbox capacity` row. It fails when no node has room for the smallest sandbox (4 CPU, 8 GiB of memory and 60 GiB of ephemeral storage) after `advanced.jobs.sandbox.nodeHeadroom`, and warns when no node can take the larger sizes, with the repositories that need them. On `upgrade` and `config set` the row only warns, and also when a node autoscaler can add larger nodes.
