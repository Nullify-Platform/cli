### Fixed

- `nullify selfhosted setup` checks the webhook host against the ACM certificate in `exposure.webhooks.annotations` when the values name one.
- `nullify selfhosted github create` registers the callback URL of `ingress.hosts.dex` when the values set that host.
- The advice for a TLS certificate that misses a host names each host, and no longer proposes a wildcard that does not cover all of them.
- The check of the sandbox security group on Amazon EKS also looks for TCP port 9000 when the release runs its own object store.
- `nullify selfhosted license usage export` no longer prints an amount in dollars.
