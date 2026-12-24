### Fixed

- `nullify usage`, `usage defaults` and `usage users` work on a self-hosted install whose API is below a path, such as `https://nullify.example.com/api`. Before, the CLI left the token out, and the API answered 401. The same fault is fixed for `nullify git events`, for the code ownership and build commands that the session start hook adds, and for the security commands in an embedded agent terminal, such as `/owners`, `/logs` and `/budget`. The token still goes only to the configured scheme, host and port, to paths below the API path, and never after a redirect.
