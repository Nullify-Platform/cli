### Fixed

- When `nullify selfhosted config set`, `config unset`, `integrations create` or `sso create` fails and its rollback fails too, the error names the earlier revision as the way back only when helm deployed it and all its workloads were ready before the change. Otherwise it says why the CLI cannot prove that, and points to `nullify selfhosted doctor` and `nullify selfhosted health`.
