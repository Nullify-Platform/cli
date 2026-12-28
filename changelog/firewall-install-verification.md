### Fixed

- Package launchers stop recognized installs when a check cannot finish. They previously allowed some installs after a warning. Sign in, verify access with `nullify firewall doctor`, and retry with a supported source and version.
- Managed devices configured to deny unchecked packages now keep that setting during audit, warning and override flows.
- `nullify firewall test` checks package launchers and required repository hooks. Status lists stale launchers, and chat counts only working launchers on your PATH.
- Git and package override confirmations distinguish enabled security notifications from delivery.
