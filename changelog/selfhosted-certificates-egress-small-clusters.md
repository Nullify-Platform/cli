### Added

- `nullify selfhosted doctor` warns when a node has too little disk for the images and a scratch volume, when `advanced.jobs.maxConcurrent` is still the limit of a smaller cluster, and when the task Jobs need more than `advanced.jobs.resourceQuota`.
- `doctor --in-cluster` and `setup` compare the clock of the nodes with the servers that they reach.

### Changed

- `nullify selfhosted setup` and `config init` with the profile `minimal` and the database in the cluster write one replica of the api, the sandbox resolver and each Temporal role.
- `doctor` fails when each sandbox node is too small for the smallest sandbox, also with a node autoscaler. The smallest sandbox now needs 2 CPU, from `advanced.jobs.sandbox.minimumCPU`, and the check counts the scheduling and the overhead of the RuntimeClass.
- `doctor` and `setup` do not ask for a sandbox RuntimeClass or sandbox nodes when no enabled product runs a sandbox.
- `nullify selfhosted certs status` and `health` warn for a cert-manager certificate only when its renewal is late.

### Fixed

- `certs status` and `health` read every certificate of a file, those of Temporal and of the internal servers, and the CAs of `advanced.trust`. When a load balancer or a Gateway ends TLS, they read the certificate that each host serves.
- `doctor --in-cluster` tests the Nullify services and Bitbucket Cloud too. With `advanced.proxy`, `doctor` and `setup` send a request to each host through the proxy, and fail for a host that it refuses. Before, they tested only the connection to the proxy.
