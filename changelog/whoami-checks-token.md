### Fixed

- `nullify whoami` checks an API token or a GitHub Actions token with the server. For a deleted or expired token it said `authenticated: true`; now it says `false` and names the reason. When the server gives no answer about the token, `whoami` shows the error and leaves `authenticated` out.
