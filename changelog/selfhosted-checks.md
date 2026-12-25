### Fixed

- `selfhosted preflight`, `doctor` and `install` fail when the cluster has no room for the release, also when another Pod requests a part of a byte or of a millicore, for example memory `107374182400m`. Before, one such Pod turned the node capacity check into a warning.
- Support bundles, `diagnose` and error texts mask a bearer or basic credential that comes after a tab or on the next line.
- The commands that send the licence to Nullify follow no redirect.
- The advice for an image pull error names `selfhosted registry pull-secret refresh --apply`. The command that it named before also needed `--token-service-url`.
- `selfhosted diagnose` and `events` say when they cannot read the events of the Job namespace, and exit with an error. Before, they left these events out.
- `selfhosted update check` says that the support window ended also when the licence allows no newer release.
