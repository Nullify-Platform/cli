### Fixed

- The preflight of `nullify selfhosted upgrade`, `config set` and `install` tests the addresses under the network policies of the new values. Before, it ran under those of the installed release, so it could not pass for a new outbound proxy on a private address, and it did not find closed egress that blocks an external object store with buckets of your own.
- A chart that starts its own preflight under the installed network policies still needs two commands for a new proxy on a private address. The preflight now stops before any change and prints the first one.
- When the checks of the preflight Pod do not end in time, the message says that an address does not answer. Before, it said that the connection to the cluster was lost.
- The preflight of a command that changes the release keeps the CA bundle of the values.
