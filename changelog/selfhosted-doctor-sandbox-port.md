### Added

- `nullify selfhosted doctor` has the row `sandbox TCP port 5353`. It fails when a Pod with the labels of a sandbox does not reach the sandbox resolver over TCP port 5353. The next release requires this port for sandboxes, so run `doctor` before you upgrade. When the port is closed, open it in the security group, the firewall and the network policies.
