### Fixed

- `nullify api` commands that take a JSON body (`--data`, `--data-file` or stdin) send an empty list or map that you set, such as `"protectedRefPatterns": []`, at any level of the body. Before, they left it out without a message, and the API could then keep or restore its default for that setting. A list or map that you do not set stays out of the request. The JSON output of commands and MCP tools now also shows the empty optional lists and maps that the API returns, which it left out before.
