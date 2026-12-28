### Added

- `nullify selfhosted setup` checks that each image of the release is in your own registry, with your image pull Secrets, also on an air-gapped install. Before, a missing image showed only when a Pod failed.
- `setup`, `upgrade`, `config set` and `restore` copy the image pull Secrets of `advanced.images.pullSecrets` to the other namespaces of the release. You no longer create them there during the install. `doctor` and `health` compare the copies, and `nullify selfhosted registry pull-secret refresh --apply` renews them.
- `nullify selfhosted registry pull-secret refresh --apply` makes the Secrets of `advanced.images.pullCredentials.extraSecrets`.

### Changed

- `setup`, `config init` and `config set` take the models, the features and the platform defaults from the chart that they use, so a model of a new release needs no new CLI.
- On AKS, `setup` asks for the ingress class and for the class of the webhook ingress, because the chart has no default for them.

### Fixed

- `--ai-model`, `--bedrock-models` and the `--model-*` flags accept `opus-5.6` and `sonnet-5.6`.
- `nullify selfhosted integrations create jira --apply` makes the files of the Forge app without `--chart`. Before, it always stopped.
