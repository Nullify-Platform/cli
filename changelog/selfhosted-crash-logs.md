### Fixed

- `nullify selfhosted support-bundle --full` has the last log of each container that restarted, in `<pod>.<container>.previous.log`. Before, it had none for a Pod with a container that did not restart, such as an init container. When one container of a Pod has no log yet, the bundle still has the logs of the others, and `errors.txt` says which log is missing and why.
- The progress of an install or upgrade says when it cannot read the log of a crashed container. Before, it said that the log is empty.
- `nullify selfhosted restore` names the keys of a missing Secret of the sign-in connectors in the command that makes it, and says when it knows only some of the keys of a Secret.
