### Added

- `nullify selfhosted sso create saml` and `sso create ldap` connect a SAML 2.0 provider, Active Directory or OpenLDAP through Dex, and keep the other connectors.
- `nullify selfhosted setup --default-role` sets the role of the members of your GitHub organization or GitLab group, and `--member-group` maps a group of your OIDC issuer to the role member. `sso create` takes both flags.
- `nullify selfhosted health` and `doctor` report stopped workloads, whether the API and the public address answer, the running work, the scheduled backups, and volumes whose use cannot be read.
- `doctor` warns when `bash` or `openssl` is missing, when the CLI is too old for the release, and when supply chain scans read public GitHub data without a token.

### Changed

- `doctor` makes every check of `health`, from one toolbox Pod. The row `workloads` is now `rollout`.
- `nullify selfhosted setup` gives the members of the GitHub organization or GitLab group the role viewer by default. Before, only the administrator could sign in.

### Fixed

- `nullify selfhosted config set` and `sso create` work on an install whose only administrator is `admin.subject`. The refusals now come from the installed chart.
- `health` no longer fails on an install with the git mirror.
- `health` reads the vulnerability database and the AI gateway of a release that uses TLS between its Pods.
