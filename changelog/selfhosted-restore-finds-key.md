### Changed

- `nullify selfhosted restore` and `backup verify` find the private key that `setup` saved on this machine, so `--secrets-key` is necessary only for another key. They name the file that they use, and only read it.
- A restore of the databases with `nullify selfhosted restore --apply` ends with the next steps: the DNS names with the address of the load balancer of this cluster, and the buckets whose files the backup does not hold. Before, it did not say that a new install has a new address.
