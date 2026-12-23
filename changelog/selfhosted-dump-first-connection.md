### Fixed

- `nullify selfhosted backup` and `upgrade` wait until each database server answers a short query from the new toolbox Pod before they start its first dump, with 30 seconds for each of 5 attempts. Before, a first connection whose answer got lost held the dump for 10 minutes. In an `upgrade` and with `--quiesce` the workloads were stopped all that time.
