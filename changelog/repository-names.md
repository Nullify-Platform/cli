### Added

- `nullify repos current [--path <folder>]` shows the repository of the git remote with the name and the ID that Nullify stores, and whether it is monitored.

### Fixed

- Commands that read the repository from the git remote find repositories of Azure DevOps and Bitbucket Data Center. Before, an HTTPS remote of these products gave a name that Nullify does not store.
- When a repository is not monitored, the message lists monitored repositories with the same name and their IDs.
