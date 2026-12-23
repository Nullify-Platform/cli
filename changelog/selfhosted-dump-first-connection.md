### Fixed

- `nullify selfhosted backup` and `upgrade` wait until the database answers a short query from the new toolbox Pod before they start a dump, with 30 seconds for each of 5 attempts. Before, a first connection whose answer got lost, for example because a NetworkPolicy applied just after the Pod started, held the dump for 10 minutes while the workloads were stopped.
