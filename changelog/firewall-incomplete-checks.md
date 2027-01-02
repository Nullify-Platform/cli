### Fixed

- Developer Firewall shows incomplete checks before long lists of findings and distinguishes a timeout from a cancellation.
- A staged scan that reaches its limit now identifies the staged changes as the source.
- An offline agent hook says when it could not finish the secrets check, and why. Previously, the warning could imply that the whole scan finished.
