### Fixed

- The `cloud identity` checks of `nullify selfhosted doctor`, `setup` and `upgrade` use the outbound proxy and the private CAs of the release. Before, they went to the cloud directly, so an installation whose only way out is a proxy got the warning `no answer from the cloud` for identities that work. They also wait until the network policies apply to the Pod of the check. When the cloud does not answer, they try once more.
