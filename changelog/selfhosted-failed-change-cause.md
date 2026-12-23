### Added

- `nullify selfhosted config set --apply` tests the address of a new AI provider from a short-lived Pod of the release before it changes anything. When the address does not answer, the command stops, says how to open it, and leaves the release as it is. The test opens a connection only: it sends no key. Behind a proxy it tests the connection to the proxy.

### Changed

- `nullify selfhosted config set`, `upgrade` and the other commands that wait for workloads say why a workload did not start: they print each Pod that is not ready, its reasons and the last lines of its log, before a rollback removes it. The error names the Pod and the reasons. `--output json` has them in the new field `pods`.
- `nullify selfhosted diagnose` also shows the log of a container that never became ready, and masks credentials in the reasons.
- The checks of Vertex AI in the regions `eu` and `us` use the address that Nullify calls, such as `aiplatform.eu.rep.googleapis.com`.
