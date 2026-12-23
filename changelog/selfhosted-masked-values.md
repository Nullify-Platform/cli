### Fixed

- `nullify selfhosted` refuses a value that is the mask `REDACTED`, in a values file (`-f`), in `--set` and in `config set`, and names its key. In 1.32.0, `config show > values.yaml` followed by `upgrade -f values.yaml` gave the release the mask instead of its credentials. Use `config show --reveal` for a values file.
- `nullify selfhosted config show` says on standard error which keys it masked, and `masked` in its JSON lists them.
- `nullify selfhosted config show` no longer masks options that hold no credential: times, limits, `tokenServiceURL`, names of Secrets, and the variables of the Dex connectors.
- `nullify selfhosted config show` and `upgrade` warn when the release itself has the mask as a value, and name the helm commands that print the values of an earlier revision. `upgrade --resume` refuses to give the release the mask.
- `nullify selfhosted` commands take a pipe as a values file, such as `-f <(sops -d values.yaml)`: they read it once. `upgrade --apply` refuses a pipe, because `--resume` must read the values again.
