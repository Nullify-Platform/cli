### Fixed

- `nullify selfhosted registry pull-secret refresh` follows the managed image registry of the release. Previously, EU and US installations using the default Australian registry could request a replica and fail the registry check.
- `release download --bundle` skips the separate chart pull. Previously, a staging machine without registry access could fail before downloading the offline bundle.
- `setup -f` accepts the private CIDRs of Bitbucket Data Center or Azure DevOps Server without asking again for the server address. Empty lists still leave the question open.
- `config init` defaults to the airgapped profile for an air-gapped licence. Previously, the default was minimal.
- `setup` saves an explicit `--dist-url` in the install profile. Previously, later commands could use a different distribution address.
