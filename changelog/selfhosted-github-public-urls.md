### Fixed

- `nullify selfhosted github create` reads `advanced.publicURL` when you run your own proxy with `ingress.mode: none`. Before, it could require a domain or register a callback on `dex.<domain>` even when you had set a different Dex origin.
- `nullify selfhosted registry pull-secret refresh` respects a managed registry pinned to `ap-southeast-2`. Before, a regional distribution address could select the EU or US replica despite that setting.
- Without a managed registry pin or a licence region, the CLI uses the install profile's region to select the registry. Before, an EU or US profile behind a distribution proxy could select the primary registry.
