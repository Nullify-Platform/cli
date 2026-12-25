### Added

- `nullify selfhosted domains` checks each host name of an installation: whether its DNS record points at the load balancer of the release, and whether the certificate that the host serves names it, is trusted and does not end soon. It reads the certificate from the host, so it also sees one of a load balancer or a gateway.
