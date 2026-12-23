### Fixed

- `nullify selfhosted` refuses a value that is the mask `REDACTED`, in a values file (`-f`), in `--set` and in `config set`, and names its key. In 1.32.0, `config show > values.yaml` followed by `upgrade -f values.yaml` gave the release the mask instead of its credentials. Use `config show --reveal` for a values file.
- `nullify selfhosted config show` says on standard error which keys it masked, and `masked` in its JSON lists them.
- `nullify selfhosted config show` and the support bundle no longer mask options that hold no credential: addresses, times and limits such as `tokenServiceURL`, names of Secrets, and the variables of the Dex connectors.
