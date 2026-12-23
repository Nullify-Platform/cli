### Fixed

- `nullify selfhosted upgrade` to a release that names its PriorityClasses in a new way works. Before, the upgrade started a Job of the new release before the new PriorityClasses existed. The cluster refused its Pod, and the upgrade stopped before the backup, with the release unchanged. The Jobs that run before the release changes now need nothing that only the new release creates. This also fixes an upgrade that sets `advanced.trust.caBundle` for the first time.
- `nullify selfhosted migrate up` finds the migrations of a release with an external database. Before, it said that the chart renders no migration Job.
- When the cluster refuses the Pod of a Job, the command stops after some seconds in place of 10 minutes. The last error repeats the reason that the cluster gives. After an upgrade that stopped before it changed the release, `nullify selfhosted doctor` names the reason too.
