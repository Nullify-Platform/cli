### Added

- `nullify scan rescan-failed` scans the repositories again whose last scan failed or did not finish. `--service` selects the scanners, `--limit` the number of repositories. The command exits with code 1 when a scan could not start.
- `nullify fix-work list`, `show`, `refresh` and `abandon` let an administrator of a self-hosted installation see and end the fixes that are stuck.
- `nullify settings` has the section `dependencies`: the waiting time of new dependency versions, accepted licences, packages that do not wait, and `internalNamespaces`, the package names that only your own registry holds. A value that begins with `@` is written with `@@`, for example `internalNamespaces=@@acme`.
- `nullify api dast` has the commands that list, preview and restore the changes of a run and that reset the login of a credential. They need an administrator of a self-hosted installation.
- Each archive, the Linux packages and the release hold `THIRD_PARTY_NOTICES`, the licences of the software that the CLI contains.

### Changed

- `nullify pentest` prints who must approve the request, and has it as `message` in its JSON output.

### Fixed

- `nullify scan repository` says that the scan starts when setup of the organization ends. Before, it printed only that the scan was queued.
