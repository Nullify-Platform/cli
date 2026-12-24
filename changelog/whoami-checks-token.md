### Fixed

- `nullify whoami` checks an API token or a GitHub Actions token with the server. For a deleted or expired token it said `authenticated: true`; now it says `false` and names the reason.
