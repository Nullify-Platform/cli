### Fixed

- The checks of `nullify selfhosted` that start a Pod no longer stop while a node pulls the image again after a failed attempt. Before, one early `no such host` or refused login could end the check during a good slow pull. A pull that breaks near the end of the time gets 2 more minutes for another attempt.
- A login that the registry refuses in one namespace stops the other cloud identity checks with the same login, whatever the order of the checks.
- `nullify selfhosted diagnose` and a failed `config set` print the log of the crashed run when the container has just started again and has no log yet.
- `nullify selfhosted secrets list` also marks the encryption keys in the Secret that the deployed revision uses when a later upgrade failed.
