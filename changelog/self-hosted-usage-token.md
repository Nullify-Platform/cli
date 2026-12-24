### Fixed

- `nullify usage`, `usage defaults` and `usage users` work on a self-hosted install whose API is below a path, such as `https://nullify.example.com/api`. Before, the CLI left the token out, and the API answered 401. The same fault is fixed for the Git firewall events, the firewall overrides in `nullify chat`, and the code ownership and build commands that the session start hook adds. The token still goes only to the configured scheme, host and port, to paths below the API path, and never after a redirect.
