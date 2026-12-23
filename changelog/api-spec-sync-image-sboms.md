### Added

- `nullify api context get-sboms-repository-images <repositoryId>` lists the container images that a repository uses and the state of the SBOM of each. `get-sboms-repository-image <repositoryId> <imageId>` prints the packages of one image, and `get-sboms-repository-images-export <repositoryId> <imageId>` exports its SBOM as CycloneDX or SPDX. Pass `--prefer-url true` for a large image.
- `nullify api manager list-engagement-developers` and `list-engagement-repositories` print how people and repositories respond to requests for fixes. `nullify api manager list-package-firewall` says if your Nullify instance runs the package firewall.
- `nullify pentest get-pentest-scans-changes <scanId>` lists the writes that a pentest sent, and `nullify pentest create-pentest-scans-changes-restore-requests <scanId>` asks Nullify to restore some of them. Both are also under `nullify api dast`. They return 404 until Nullify turns on restore requests for your workspace.
- `nullify api admin list-access-users --is-activated true` or `false` keeps only the users with or without activated access. A Nullify server without this filter ignores it and returns every user.
- The request body of the `nullify api dast` commands that create and update a web service takes `scopeAllowedOperations`, and the body of `nullify api admin update-mapping` takes `confirmChat`.
