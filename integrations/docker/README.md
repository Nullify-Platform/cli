# Nullify for Docker MCP Toolkit

This preview adds the hosted [Nullify Cloud MCP server](https://docs.nullify.ai/cli/cli/install-hosted-mcp)
to a dedicated Docker MCP profile. You need Docker MCP Toolkit and access to a
Nullify Cloud workspace. For a self-hosted workspace, use the
[local CLI](https://github.com/Nullify-Platform/cli) instead.

The profile has been tested offline with Docker MCP CLI v0.44.3. New client
registration, sign-in and live tool discovery still need verification.
Creating a profile alone does not authorize the connection.

## Create a test profile

Start in this directory on macOS or Linux. Check `docker mcp profile list`.
Choose an unused ID for `profile_id` and keep this shell open through cleanup.
The commands stop before importing if the profile directory already exists.
If any step fails, stop and check what was created before retrying.

```sh
profile_id=nullify-review
catalogs="$HOME/.docker/mcp/catalogs"
profile_dir="$catalogs/$profile_id"
mkdir -p "$catalogs" &&
  mkdir "$profile_dir" &&
  cp nullify.yaml "$profile_dir/nullify.yaml" &&
  docker mcp profile create --id "$profile_id" --name "Nullify review" \
    --server "file://$profile_dir/nullify.yaml" &&
  docker mcp profile show "$profile_id"
```

Check that the profile contains one server named `nullify` and that its
endpoint is `https://mcp.nullify.ai/mcp`. The YAML declares the OAuth provider
and the names Docker uses for credentials. Keep credentials out of the file.

## Verify the connection

1. In Docker Desktop, open MCP Toolkit and select the test profile. Authorize
   Nullify through the browser. Confirm the account and workspace before
   granting access. If authorization fails, stop and contact
   [Nullify support](mailto:support@nullify.ai) with the client version and
   error message. Remove any codes, tokens and private workspace data first.
2. Connect a test client to this profile. Check which tools it can see.
   The hosted service can offer actions that change data. Keep tool approval
   enabled and use an existing test workspace for the first read.
3. Check that the returned workspace matches the one you selected. Revoke
   the test authorization and disconnect the test client when finished.

## Remove the profile

Revoke the authorization separately before removing the profile. Verify the
ID and remove only the profile you created. This deletes its saved settings.

```sh
docker mcp profile remove "$profile_id" &&
  docker mcp profile list
```

Confirm the profile is gone. If setup created `$profile_dir`, remove only
the copied `nullify.yaml` inside it and then remove the empty directory.

See [Docker's CLI guide](https://docs.docker.com/ai/mcp-catalog-and-toolkit/cli/)
for profile management and client configuration.
