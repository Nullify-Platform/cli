### Breaking

- The gateway answer of `--ai-providers` is `openai-compatible`, the name in the chart, and no longer `openaiCompatible`. `--ai-base-url`, `--ai-model` and `--ai-gateway-api-key` are now `--openai-compatible-url`, `--openai-compatible-models` and `--openai-compatible-api-key`, and setup writes the key as `openai-compatible-api-key` in the Secret `nullify-ai`.
- The default `--object-store-provider` of an external object store is `gcs` on `gke` and `azureBlob` on `aks`. Give `s3` or `s3Compatible` to use another store.
- `--scm bitbucket-datacenter` needs `--scm-host`, the host name of the server.

### Added

- `nullify selfhosted setup`, `config init` and `config set` write each AI provider of the chart except Gemini: Vertex AI, Microsoft Foundry, Azure OpenAI and Anthropic-compatible gateways are new, with Amazon Bedrock API keys, Anthropic federation, request headers for gateways and several models for each provider. `--model-fast` is new, and `config set` takes each `--model-*` flag.
- `--scm bitbucket-cloud`, `azure-devops` and `azure-devops-server`. For Azure DevOps Server, setup can read the id of the collection from the server.
- `--object-store-provider gcs` and `azureBlob`, which sign in with the workload identity of the cluster.
- `--package-mirror-npm` and the flags for seven more package managers, for an air-gapped install.
- `nullify selfhosted access rights` prints or checks the Kubernetes rights for `health`, `doctor` or an upgrade.
- `nullify selfhosted access network-allowlist` shows or clears the network allowlist of an organization.
- `nullify selfhosted license install` applies a licence that changes the AI source in one step. For your own providers, give `--ai-providers` in the same command.

### Changed

- `nullify selfhosted doctor` shows `NOT CHECKED` when your account may not read objects outside the namespaces of the release. Before, it reported a failure.
- An install or an upgrade stops before its first change when your account cannot write the objects of the cluster that the release needs.
- `doctor` tests the hosts of Bitbucket Data Center and Azure DevOps Server, and fails when the values do not name them.

### Fixed

- `config set --ai-providers` clears the provider of a role when the new list does not have it. Before, the chart refused the change.
