### Changed

- The secrets check of the Git firewall runs only on your computer. It no longer waits for an answer from the workspace, and it does not report a variable reference such as `${DB_PASSWORD}`.

### Fixed

- The destination check of the Git firewall reads the clone addresses of Bitbucket, Azure DevOps and self-managed servers: a user name, a port, `~user` paths, spaces in project names, IP addresses and short host names. An address that it cannot read has its own message.
