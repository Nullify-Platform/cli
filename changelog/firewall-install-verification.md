### Changed

- The Developer firewall always blocks Git secrets and incomplete checks, including for older policy revisions. A secret, integrity or incomplete check block cannot receive an override or approval.
- Local chat and managed Claude Code, Codex and Cursor hooks check Git operations before execution. Regenerate the settings with `nullify integrate all --managed --print`, deploy them, and check for missing hooks with `nullify doctor --managed`.

### Fixed

- Malware, canary packages and packages explicitly denied by your organization always block, including in audit and warning tiers. These rules cannot receive an override or approval.
- Package launchers stop recognized installs when a check cannot finish. They previously allowed some installs after a warning. Sign in, verify access with `nullify firewall doctor`, and retry with a supported source and version.
- Managed devices configured to deny unchecked packages now keep that setting during audit, warning and override flows.
- `nullify firewall test` checks package launchers and required repository hooks. Status lists stale launchers, and chat counts only working launchers on your PATH.
- Git and package override confirmations distinguish enabled security notifications from delivery.
- Git and package overrides require a matching event receipt for every overridden rule. Notifications omit package manager arguments.
- Developers can check license override eligibility without access to administrator policy settings.
