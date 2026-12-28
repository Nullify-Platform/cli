### Breaking

- Generated `nullify api` commands now report missing or empty required query flags before contacting the API. Run the command with `--help` to find flags marked `(required)`, then pass an explicit value for each one in your scripts. For example, use `nullify api context list-search --q=repository`. The deprecated `nullify api asset-graph list-search` alias also needs `--q`.
