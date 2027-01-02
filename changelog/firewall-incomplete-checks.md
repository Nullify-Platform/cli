### Fixed

- Developer Firewall shows incomplete checks before long lists of findings and distinguishes a timeout from a cancellation.
- A staged scan that reaches its limit now identifies the staged changes as the source.
- An offline agent hook reports how many files it checked when a repository could not be read. Previously, the warning could imply that the whole scan finished.
