### Changed

- The gateway backend starts with the model that Nullify recommends for your organization, not with a fixed Claude model. `/model`, `nullify gateway status` and `GET /v1/models` of `nullify gateway proxy` list the models that you can use, also when your organization has no list of allowed models. When Nullify names none, choose one with `/model` or `--model`.
- `nullify gateway status --json` and `nullify gateway proxy --json` have `servedModels`.

### Fixed

- `nullify gateway proxy` and the gateway backend wait up to 10 minutes for the first answer of a model, as the server does. Before, they stopped after 60 seconds, although the call still counted towards your limit.
