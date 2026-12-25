### Fixed

- `nullify selfhosted license install --apply` fails with exit code 6 when another operation holds the release. The licence is stored, but its settings are not applied: run the same command again after that operation. Before, it ended with exit code 0 and said that the other operation applies them. With `--pending` it refuses before it stores the licence, and a repeat applies the settings that an earlier run did not.
- `nullify selfhosted release verify <version>` refuses `--chart` and `--signature` without `--file`. Before, it ignored them and said `verified`.
- `nullify selfhosted registry pull-secret refresh --jobs-namespace` writes the Secret that `advanced.images.pullCredentials.secretName` names.
- `nullify selfhosted install add` saves the full path of the licence file and the kubeconfig, so the profile works in every folder.
- `vulndata download --db-snapshot`, `migrate up`, `integrations check sso` and `support-bundle` name a next command that works.
