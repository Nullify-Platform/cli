### Fixed

- `nullify selfhosted doctor` says that it was interrupted after Ctrl-C, and names the command to run again. Before, it reported the checks that the signal stopped as failed or NOT CHECKED and advised `doctor --fix`.
- An install or upgrade that waits for the workloads names the first vulnerability data import only when one runs, with its sources. Before, it named the containers of other workloads as sources.
- After an upgrade that stopped early, `doctor` says that the release runs as before only when its workloads run.
