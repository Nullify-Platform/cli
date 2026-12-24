### Changed

- The README and the help of `nullify agent` and `nullify agent enroll` no longer say that agent hosts are not generally available. On an older Nullify server without them, `nullify agent enroll` still stops with an error and does not enrol the machine.

### Fixed

- The README, the help and the errors of `nullify agent enroll` and `nullify agent unenroll` no longer send you to a settings page that does not exist. An admin creates the one-time code for a server with `POST /manager/agent-hosts` of the Nullify API, and a host is revoked with `DELETE /manager/agent-hosts/{hostId}`.
