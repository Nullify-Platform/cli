# Deploy managed package commands

Use a dedicated pilot device group and a disposable developer profile. A launcher
routes commands through `nullify packages run --managed -- <manager> …`. The
network policy must also cover programs that never invoke a launcher. The tenant
gateway checks downloads, including transitive dependencies.

The customer configures network restrictions using its chosen provider. The CLI
and tenant gateway have no dependency on a network vendor. The optional example
below illustrates one customer-managed deployment.

## Prepare a machine

1. Enable enforcement for the required ecosystems in the tenant. Publish the
   policy and verify gateway health. Deploy the signed CLI and signed
   `nullify-pkg` helper with the `gate` command. Enroll in system scope and run
   the helper's per-user configuration step for each user. Keep credentials in
   the helper-managed files. Never put them in settings, Terraform or arguments.
2. Copy [managed-settings.json](managed-settings.json) to the [machine settings
   directory](../../docs/managed-settings.md#1-where-the-cli-reads-managed-settings)
   as `managed-settings.d/90-package-firewall.json`. Replace the host with the
   exact enrollment DNS name and list only the native executables installed by
   IT. Pin the CLI version, organization and host in the base policy. Deliver
   the pins with this CLI version even if a previous policy already specified
   `packageGateway`. A missing pin stops managed runs.
3. Use real absolute paths without symlinks. On Unix, the executables and
   directories must belong to root and deny group and other writes. Protect
   scripts, interpreters, libraries and PATH with device application controls.
   On Windows use local `.exe` files owned by Administrators or SYSTEM with
   restricted ACLs. Batch launchers such as `npm.cmd` require a separate
   approved executable. Keep the CLI and shim directory on the same volume.
4. After validating the settings, create launchers as the machine administrator.
   Example for a Unix installation with a protected `/opt/nullify` directory

   ```sh
   /opt/nullify/bin/nullify packages shims /opt/nullify/shims-v1
   ```

   The destination must be new. The command creates a symlink per configured
   executable name on Unix and a hard link to the CLI per name on Windows.
   Put that directory first in the managed PATH for shells, editors and jobs.
   Restart these processes and verify resolution with `command -v npm` or
   `Get-Command npm -All`. Stage a new directory for each CLI upgrade and
   switch PATH after testing it, particularly for Windows hard links.

## Configure the native clients

Per-user setup and managed shims use the same 25 command names. Personal
launchers check policy and preserve the existing registry configuration.
Managed commands also require the trusted executable and live device gate.
Refresh the helper's per-user configuration before you enable new launchers.
Install only approved client versions. Verify each client against the tenant
gateway with an empty cache. Examples below use illustrative package versions.
Check your own policy before installing a package.

| Managed command names | Example of pinned input | Required download route |
|---|---|---|
| `npm`, `npx`, `pnpm`, `pnpx`, `yarn`, `bun`, `bunx`, `volta`, `deno` | `npm install lodash@4.17.21`, `deno add npm:lodash@4.17.21` | The helper's npm-family settings and the tenant `/npm/` registry. Deno covers npm packages only. Volta toolchains and JSR require separate controls. |
| `pip`, `pip3`, `uv`, `uvx`, `pipx`, `poetry`, `pdm`, `pipenv` | `uv pip install requests==2.31.0` | Use the tenant `/pypi/simple/` index. The helper configures pip and uv. Use an approved pip or uv backend for pipx. See the project settings below. |
| `conda`, `mamba`, `micromamba`, `pixi` | `pixi add numpy==2.2.1` | The helper configures conda and Pixi. Use `conda-forge` and `bioconda` with the tenant's `/conda/` mirrors for Pixi. |
| `go` | `go mod download golang.org/x/text@v0.20.0` | The helper sets the sole proxy to `/go/` and routes signed checksum lookups through `/go/sumdb/sum.golang.org`. Retain the module path's case. |
| `cargo` | `cargo install ripgrep --version 14.1.1`, `cargo add serde@=1.0.200` | The helper replaces crates.io with the tenant's authenticated sparse index at `/cargo/`. Pin Cargo.toml requirements with `=1.0.200`. |
| `gem`, `bundle` | `gem install rack -v 3.1.8`, `bundle add rack --version 3.1.8` | The helper writes RubyGems sources and a Bundler mirror for `https://rubygems.org` using `/gem/`. Use literal, exact Gemfile versions. |

The helper stores private client files under `nullify/pkgfirewall/clients` in
the user's OS configuration directory. The launcher selects those files
through `GOENV`, `GOAUTH`, `NETRC`, `CARGO_HOME`, `GEMRC`,
`BUNDLE_USER_CONFIG`, `PDM_CONFIG_FILE`, `PIXI_HOME` and
`RATTLER_AUTH_FILE` as appropriate. Treat the files as credentials. Never
copy them to a project, shell profile or support log. Cargo and Pixi use
separate managed homes. Review their binary installation paths during the pilot.
Managed Go uses the installed toolchain and disables workspace selection.
Remove conflicting registry variables and project overrides before rollout.

Use [Poetry's primary package source](https://python-poetry.org/docs/repositories/)
in the project's `pyproject.toml`. Replace the example hostname with the
enrolled gateway and keep the trailing slash. The launcher requires this
single primary source when it checks a Poetry project.

```toml
[[tool.poetry.source]]
name = "nullify"
priority = "primary"
url = "https://replace-with-tenant.pkg.example/pypi/simple/"
```

The launcher sets [Pipenv's mirror](https://pipenv.pypa.io/en/latest/configuration.html)
and disables dotenv loading. Keep the default PyPI source in Pipfile.
[PDM](https://pdm-project.org/latest/reference/cli/) uses the helper's
private configuration. For projects with custom indexes, Git sources,
local replacements or dynamic manifests, review compatibility before
enforcing the policy. An unverified install can be refused. Use the native
[Go](https://go.dev/ref/mod), [Cargo](https://doc.rust-lang.org/cargo/commands/cargo-install.html),
[RubyGems](https://guides.rubygems.org/configuration/) and
[Pixi](https://pixi.prefix.dev/latest/reference/pixi_configuration/) documentation
to check that the installed clients honor these settings.

Managed runs refuse common alternate registry flags, proxy environment
variables, direct URL arguments and project source overrides. Use transparent
network forwarding. The checks deliberately reject some ambiguous project
files and arguments. The helper verifies enrollment, installed registry
settings and the live enforcement canary before the manager starts. Existing
install input limits apply, including 4 MiB of install inputs, 64 MiB for a
lockfile, and 50 packages and 64 KiB of helper JSON per check batch. A check
uses as many batches as the lockfile needs. All batches share one 20-second
deadline.

Absolute executable paths, `python -m pip`, shell functions, other package
managers, lifecycle scripts, custom download clients and local caches can avoid
command interception. Restrict alternate clients and untrusted code with device
controls. Review existing caches, installed packages and lockfiles separately.
A hard-coded public download URL should fail until its source is corrected.

## Optional Zscaler Internet Access example

**The final rules deny all other internet traffic for the selected devices.**
Use a separate pilot group. Before these rules, add only narrow, reviewed
exceptions for managed DNS, enrollment, identity, device management, Nullify
control services and Zscaler connectivity. Exclude the gateway's own upstream
network from this device group. Check for earlier broad allows or proxy relays.
An overly broad exception defeats the restriction.

1. Configure [Client Connector forwarding profiles](https://help.zscaler.com/client-connector/configuring-forwarding-profiles-zscaler-client-connector)
   for enforced, fail-closed forwarding on and off the corporate network.
   Include IPv4, IPv6 and UDP. Block unapproved DNS, tunnels and proxies,
   including QUIC, and prevent users disabling forwarding. Apply equivalent
   egress limits to containers, VMs, WSL and build runners. Verify those
   environments actually reach the scoped rules.
2. Confirm [firewall filtering](https://help.zscaler.com/zia/about-firewall-filtering)
   and [DNS and FQDN policy](https://help.zscaler.com/zia/configuring-firewall-policies)
   are available and cover web proxy traffic. Resolve the pilot device group
   ID and the network service ID for TCP 443. Reserve three consecutive firewall
   rule positions and two URL filtering positions ahead of broad allow rules.
3. Review the [Terraform module](zscaler/main.tf) with the ZIA administrator.
   Example in a Terraform root next to the `zscaler` directory, with placeholder
   IDs and positions

   ```hcl
   module "package_pilot" {
     source                = "./zscaler"
     gateway_host          = "replace-with-tenant.pkg.example"
     pilot_device_group_id = 10001
     https_service_id      = 10002
     first_order           = 20
     first_url_order       = 20
     enable_pilot          = false
   }
   ```

   Use `terraform init -backend=false` and `terraform validate` in an isolated
   copy for schema checks. For change review, use the organization's configured
   provider and state to inspect the plan. The rules start disabled. Applying
   even a disabled plan creates a tenant URL category and can affect ordering.
   Inspect [firewall rules](https://github.com/zscaler/terraform-provider-zia/blob/master/docs/resources/zia_firewall_filtering_rule.md),
   [URL categories](https://github.com/zscaler/terraform-provider-zia/blob/master/docs/resources/zia_url_categories.md)
   and [URL rules](https://github.com/zscaler/terraform-provider-zia/blob/master/docs/resources/zia_url_filtering_rules.md)
   for the selected provider release. Use the organization's normal change
   process to enable and activate the reviewed pilot.

| Policy | Match, in priority order | Action |
|---|---|---|
| Firewall | [Direct registries and the public probe](zscaler/blocked-hosts.txt) | Reset, with no HTTP block page |
| Firewall | Exact enrolled gateway, TCP 443 | Allow |
| Firewall | Remaining device traffic | Reset |
| URL filtering | HTTPS for the tenant gateway category | Allow |
| URL filtering | Remaining web traffic | Block |

The helper treats **any HTTP response**, including an HTTP 403 block page,
from a direct probe as reachable. Confirm the firewall resets those connections
before URL filtering can serve a page. The helper probes `www.nullify.ai` as a
public control. Keep it blocked. Avoid wildcard allows, including
`*.nullify.ai`. A host list alone cannot cover alternative mirrors or shared
CDN addresses. Confirm the URL policy enforces the actual destination on shared
addresses and prevent uninspected proxy routes.

## Verify before expanding the pilot

Run these checks as a standard user with a fresh profile and empty package
caches. Record the device, policy revision, decision and network rule for each
test. Exclude access tokens, raw configuration files and credential-bearing
paths from the evidence.

1. Run `nullify doctor --managed`, `nullify-pkg status`, `npm --version` and
   `nullify packages run --managed -- npm --version`. Expect the installed
   manager version from both commands. In a disposable profile with the
   enrollment missing, verify the launcher stops before starting the manager.
2. Run `nullify packages check npm:nullify-pkgfirewall-canary@1.0.0`. Expect
   the canary rule and a denial. A connectivity error fails this test.
3. In an empty test project, run `npm install --ignore-scripts --no-audit --no-fund <approved-name>@<version>`
   with a reviewed package and exact version. Check the gateway logs for the
   metadata and artifact decisions, including a transitive dependency. Repeat
   for each deployed ecosystem. Verify a deliberately blocked version fails
   with the expected policy rule, including when selected transitively.
4. For a requestable decision, inspect `nullify-pkg why npm <name>@<version>`.
   Use `nullify-pkg request npm <name>@<version> --reason "<business reason>"`
   and verify the request stays blocked until an authorized reviewer approves
   it. Confirm the exception only covers its intended scope and expires.
5. Verify `npm view demo --registry=https://registry.npmjs.org` and an
   unapproved project registry override stop at the CLI. Separately, use the
   organization's network test client to confirm each direct probe, an
   unlisted test mirror and a disallowed proxy are blocked without receiving
   HTTP responses. Verify the actual deny rules in the ZIA logs.
6. Test loss of gateway connectivity on an isolated pilot device. Confirm the
   command fails and no public download occurs. Repeat on and off site, in
   each covered execution environment and after restarting the machine.

If a test fails, keep outbound restrictions in place. Restore the previous
signed client, helper, managed settings and PATH together. Investigate the
failed gate or network policy before expanding the group.
