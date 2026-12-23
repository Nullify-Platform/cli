### Added

- `nullify selfhosted secrets rotate <name>` writes a new random value for one of six keys of the release and restarts the workloads that read it. The preview says what stops working during the restart. When a workload does not start with the new value, the old one comes back.
