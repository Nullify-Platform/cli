### Fixed

- The preflight of `nullify selfhosted upgrade`, `config set` and `install` runs under the network policies of the new values. Before, it ran under those of the installed release: an outbound proxy on a private address could not be turned on in one command, and closed egress that blocks the object store was found only after the change.
- When the checks of the preflight Pod do not end in time, the message says that an address does not answer. Before, it said that the connection to the cluster was lost.
