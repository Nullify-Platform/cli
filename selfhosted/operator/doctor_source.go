package operator

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// privateHostSuffixes are the name endings of hosts that resolve inside a
// private network, whose certificates usually come from a private CA.
var privateHostSuffixes = []string{".local", ".internal", ".lan", ".corp", ".home.arpa", ".intranet"}

// lookupTimeout bounds the DNS lookup of a source control host.
const lookupTimeout = 5 * time.Second

// scmEndpoint is a source control server that the values enable.
type scmEndpoint struct {
	option  string
	baseURL string
	// privateCIDRs are the ranges that the option admits for this server, beside
	// the egress ranges of the release. server is true for a host of the customer
	// whose port the values do not give.
	privateCIDRs []string
	server       bool
}

// scmEndpoints lists the enabled source control servers that the install
// reaches over the network. Bitbucket Cloud is not in the list: its URL is
// always https://bitbucket.org, a public host with a public certificate.
func scmEndpoints(values *chartValues) []scmEndpoint {
	var endpoints []scmEndpoint
	for _, provider := range []struct {
		option string
		scm    scmProvider
	}{
		{"advanced.scm.gitlab", values.Advanced.SCM.GitLab},
		{"advanced.scm.azureDevOps", values.Advanced.SCM.AzureDevOps},
	} {
		if provider.scm.Enabled && provider.scm.BaseURL != "" {
			endpoints = append(endpoints, scmEndpoint{option: provider.option + ".baseURL", baseURL: provider.scm.BaseURL})
		}
	}
	if values.GitHub.Enabled && values.GitHub.BaseURL != "" {
		endpoints = append(endpoints, scmEndpoint{option: "github.baseURL", baseURL: values.GitHub.BaseURL})
	}
	for _, servers := range []struct {
		option string
		privateServers
	}{
		{"advanced.scm.bitbucketDataCenter", values.Advanced.SCM.BitbucketDataCenter},
		{"advanced.scm.azureDevOpsServer", values.Advanced.SCM.AzureDevOpsServer},
	} {
		for i, host := range servers.Hosts {
			endpoints = append(endpoints, scmEndpoint{option: fmt.Sprintf("%s.hosts[%d]", servers.option, i), baseURL: "https://" + host, privateCIDRs: servers.PrivateCIDRs, server: true})
		}
	}
	return endpoints
}

// checkServerHosts fails a server of the customer that the values do not name: the
// sandboxes cannot clone from it, and an administrator cannot connect it.
func checkServerHosts(values *chartValues, r *report) {
	servers := values.Advanced.SCM
	for _, missing := range []struct {
		option string
		used   bool
		hosts  []string
	}{
		{"advanced.scm.bitbucketDataCenter.hosts", bitbucketDataCenter(values), servers.BitbucketDataCenter.Hosts},
		{"advanced.scm.azureDevOpsServer.hosts", azureDevOpsServer(values), servers.AzureDevOpsServer.Hosts},
	} {
		if missing.used && len(missing.hosts) == 0 {
			r.add(checkResult{check: missing.option, status: statusFail, detail: "empty: nobody can connect the server, and no sandbox can clone from it",
				fix: "set it to the DNS names of the server, and its privateCIDRs to the ranges of these names"})
		}
	}
}

// onPrivateNetwork reports whether the host is an address of a private range
// or a name that only a private network resolves.
func onPrivateNetwork(host string, addrs []netip.Addr) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
	}
	if !strings.Contains(host, ".") || slices.ContainsFunc(privateHostSuffixes, func(suffix string) bool { return strings.HasSuffix(host, suffix) }) {
		return true
	}
	return slices.ContainsFunc(addrs, func(addr netip.Addr) bool { return addr.IsPrivate() })
}

// uncoveredAddresses returns the private addresses that no CIDR covers.
func uncoveredAddresses(addrs []netip.Addr, cidrs []string) []netip.Addr {
	var prefixes []netip.Prefix
	for _, cidr := range cidrs {
		if prefix, err := netip.ParsePrefix(cidr); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}
	var uncovered []netip.Addr
	for _, addr := range addrs {
		if addr.IsPrivate() && !slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }) {
			uncovered = append(uncovered, addr)
		}
	}
	return uncovered
}

func addressList(addrs []netip.Addr) string {
	names := make([]string, len(addrs))
	for i, addr := range addrs {
		names[i] = addr.String()
	}
	return strings.Join(names, ", ")
}

// resolveHost returns the addresses of a host: the host itself for an IP
// literal, else the answer of this machine's resolver.
func resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	for _, name := range names {
		if addr, err := netip.ParseAddr(name); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return addrs, nil
}

// checkSourceControl checks that the install can onboard a tenant with the
// source control systems the values enable: one is enabled, the tenant names
// an enabled one, the server certificate is trusted and the egress policies
// reach a server on a private address.
func checkSourceControl(ctx context.Context, values *chartValues, r *report) {
	if values.Advanced.Install.TestInstall {
		return
	}
	checkOnboarding(values, r)
	checkServerHosts(values, r)
	for _, endpoint := range scmEndpoints(values) {
		checkSourceEndpoint(ctx, values, endpoint, r)
	}
	checkPublicGitHubToken(values, r)
}

const publicGitHubTokenCheck = "advanced.scpm.publicGitHubToken"

// checkPublicGitHubToken warns when supply chain scans read api.github.com
// without a token. An install on github.com reads it with its own App.
func checkPublicGitHubToken(values *chartValues, r *report) {
	a := values.Advanced
	host := strings.TrimSuffix(firstNonEmpty(values.GitHub.BaseURL, githubCom), "/")
	usesGitHubCom := values.GitHub.Enabled && strings.EqualFold(host, githubCom)
	lookupsOff := a.AirGapped || values.InstallProfile().IsAirgapped() || a.PublicLookups != nil && !*a.PublicLookups
	if !values.Features.SCPM || usesGitHubCom || lookupsOff {
		return
	}
	if secret := a.SCPM.PublicGitHubToken.ExistingSecret; secret != "" {
		r.pass(publicGitHubTokenCheck, "supply chain scans read public GitHub data with the token of Secret "+secret)
		return
	}
	r.add(checkResult{check: publicGitHubTokenCheck, status: statusWarn,
		detail: "not set: GitHub allows 60 requests an hour from one address without a token, so some checks of actions and package maintainers can be missing from a scan",
		fix:    "save a token of any github.com account, with no scopes, in a Secret (key token), and set advanced.scpm.publicGitHubToken.existingSecret to its name"})
}

// checkOnboarding checks that the install has a source control system and a
// tenant of an enabled one.
func checkOnboarding(values *chartValues, r *report) {
	a := values.Advanced
	dataCenter := bitbucketDataCenter(values)
	enabled := map[string]bool{}
	for _, provider := range enabledSources(values) {
		enabled[provider] = true
	}
	if len(enabled) == 0 {
		r.add(checkResult{check: "source control", status: statusFail, detail: "no source control system is enabled: nobody can onboard a tenant",
			fix: "set github.enabled, advanced.scm.gitlab.enabled, advanced.scm.azureDevOps.enabled, advanced.scm.bitbucket.enabled (Bitbucket Cloud), or a Bitbucket or Azure tenant (Bitbucket Data Center, Azure DevOps Server) " +
				"(see the source control page of https://docs.nullify.ai/self-hosted)"})
		return
	}
	if len(a.Tenants) > 0 {
		checkTenants(a.Tenants, enabled, r)
		return
	}
	provider := firstNonEmpty(a.Tenant.Provider, "GitHub")
	if !enabled[provider] {
		r.add(checkResult{check: "advanced.tenant.provider", status: statusFail, detail: provider + " is the tenant provider, but that source control system is not enabled",
			fix: "enable it, or set advanced.tenant.provider to an enabled system"})
		return
	}
	var ownerOption string
	switch {
	case provider == "GitLab" && a.Tenant.GitLab.GroupID == "":
		ownerOption = "advanced.tenant.gitlab.groupId"
	case provider == "Bitbucket" && a.Tenant.Bitbucket.WorkspaceID == "":
		ownerOption = "advanced.tenant.bitbucket.workspaceId"
	case provider == "Azure" && a.Tenant.AzureDevOps.OrganizationID == "":
		ownerOption = "advanced.tenant.azureDevOps.organizationId"
	}
	if ownerOption != "" {
		r.add(checkResult{check: ownerOption, status: statusFail, detail: "empty: the install has no tenant", fix: "set it to the id of your top-level group, workspace or organization"})
		return
	}
	detail := "tenant " + values.tenants()[0].id
	switch {
	case provider == "Bitbucket" && dataCenter:
		detail += " on Bitbucket Data Center: connect the server in the web app (Settings, Connectors)"
	case provider == "Azure" && azureDevOpsServer(values):
		detail += " on Azure DevOps Server: connect the collection in the web app (Settings, Connectors)"
	}
	r.pass("source control", detail)
}

// installTenant is an organization of the install. The id is the one that the
// chart gives it: <provider>-<owner id>.
type installTenant struct {
	id        string
	name      string
	provider  string
	ownerID   string
	ownerType string
	// ownApp is true for an organization with a GitHub App of its own.
	ownApp bool
}

// tenants are the organizations of the install: those of advanced.tenants, else
// the one of the values.
func (v *chartValues) tenants() []installTenant {
	entries := v.Advanced.Tenants
	single := len(entries) == 0
	if single {
		t := v.Advanced.Tenant
		entries = []tenantEntry{{
			Provider: firstNonEmpty(t.Provider, "GitHub"), GitHubOwnerID: v.GitHub.OwnerID, GitLabGroupID: t.GitLab.GroupID,
			BitbucketWorkspaceID: t.Bitbucket.WorkspaceID, AzureOrganizationID: scalar(t.AzureDevOps.OrganizationID),
		}}
	}

	tenants := make([]installTenant, 0, len(entries))
	for _, entry := range entries {
		_, ownerID := entry.idOption()
		switch entry.Provider {
		case "Bitbucket":
			ownerID = strings.Trim(ownerID, "{}")
		case "Azure":
			ownerID = strings.ToLower(ownerID)
		}
		id := entry.Provider + "-" + ownerID
		tenants = append(tenants, installTenant{id: id, name: firstNonEmpty(entry.DisplayName, id), provider: entry.Provider, ownerID: ownerID, ownApp: entry.OwnGitHubApp})
	}
	if single && tenants[0].provider == "GitHub" {
		tenants[0].ownerType = v.GitHub.OwnerType
	}
	return tenants
}

// enabledSources returns the tenant providers whose source control system the values enable.
func enabledSources(values *chartValues) []string {
	scm := values.Advanced.SCM
	var enabled []string
	for _, source := range []struct {
		provider string
		on       bool
	}{
		{"GitHub", values.GitHub.Enabled},
		{"GitLab", scm.GitLab.Enabled},
		{"Bitbucket", scm.Bitbucket.Enabled || bitbucketDataCenter(values)},
		{"Azure", scm.AzureDevOps.Enabled || azureDevOpsServer(values)},
	} {
		if source.on {
			enabled = append(enabled, source.provider)
		}
	}
	return enabled
}

// bitbucketDataCenter reports a Bitbucket tenant without Bitbucket Cloud: the
// tenant is on Bitbucket Data Center, which needs no advanced.scm.bitbucket
// values. An admin connects the server in the web app after the install.
func bitbucketDataCenter(values *chartValues) bool {
	return !values.Advanced.SCM.Bitbucket.Enabled && hasTenantOf(values, "Bitbucket")
}

// azureDevOpsServer reports an Azure tenant without Azure DevOps Services: the
// tenant is a collection of Azure DevOps Server.
func azureDevOpsServer(values *chartValues) bool {
	return !values.Advanced.SCM.AzureDevOps.Enabled && hasTenantOf(values, "Azure")
}

func hasTenantOf(values *chartValues, provider string) bool {
	if tenants := values.Advanced.Tenants; len(tenants) > 0 {
		return slices.ContainsFunc(tenants, func(tenant tenantEntry) bool { return tenant.Provider == provider })
	}
	return values.Advanced.Tenant.Provider == provider
}

// checkTenants checks each entry of advanced.tenants: an enabled provider, a
// non-empty owner id and, with more than one tenant, a signIn rule.
func checkTenants(tenants []tenantEntry, enabled map[string]bool, r *report) {
	failed := false
	for i, tenant := range tenants {
		check := fmt.Sprintf("advanced.tenants[%d]", i)
		option, id := tenant.idOption()
		switch {
		case option == "":
			r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%q is not a tenant provider", tenant.Provider),
				fix: "set provider to GitHub, GitLab, Bitbucket or Azure"})
		case !enabled[tenant.Provider]:
			r.add(checkResult{check: check, status: statusFail, detail: tenant.Provider + " is the provider of the tenant, but that source control system is not enabled",
				fix: "enable it, or set provider to an enabled system"})
		case id == "":
			r.add(checkResult{check: check + "." + option, status: statusFail, detail: "empty: the tenant has no owner", fix: "set it to the id of your top-level group, workspace or organization"})
		case len(tenants) > 1 && len(tenant.SignIn.Groups) == 0 && len(tenant.SignIn.EmailDomains) == 0:
			r.add(checkResult{check: check + ".signIn", status: statusFail, detail: "missing: with more than one tenant, every tenant needs a rule for who may sign in",
				fix: "set signIn.groups or signIn.emailDomains"})
		default:
			continue
		}
		failed = true
	}
	if !failed {
		r.pass("source control", fmt.Sprintf("%d tenants", len(tenants)))
	}
}

// checkSourceEndpoint checks one source control server: https, a trusted
// certificate and egress to its private addresses.
func checkSourceEndpoint(ctx context.Context, values *chartValues, endpoint scmEndpoint, r *report) {
	parsed, err := url.Parse(endpoint.baseURL)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		r.add(checkResult{check: endpoint.option, status: statusFail, detail: fmt.Sprintf("%q is not a URL", endpoint.baseURL), fix: "set an https URL with the host of the server"})
		return
	}
	if parsed.Scheme != "https" {
		r.add(checkResult{check: endpoint.option, status: statusFail, detail: endpoint.baseURL + " is not https: tokens and webhook secrets would cross the network in the clear",
			fix: "serve the server over https and set its https URL"})
		return
	}
	host := parsed.Hostname()
	addrs, lookupErr := resolveHost(ctx, host)
	private := onPrivateNetwork(host, addrs)
	_, parseErr := netip.ParseAddr(host)
	literal := parseErr == nil
	if private && values.Advanced.Trust.CAConfigMap == "" {
		r.add(checkResult{check: "advanced.trust.caConfigMap", status: statusWarn, detail: host + " is on a private network: its certificate usually comes from a private CA, which the install does not trust",
			fix: "put the CA certificate in a ConfigMap with a ca.crt key and set advanced.trust.caConfigMap"})
	}
	if isClusterHost(host) {
		r.pass(endpoint.option, host+" is a Service of the cluster")
		return
	}
	if lookupErr != nil {
		r.warn(endpoint.option, fmt.Sprintf("this machine cannot resolve %s (%v): check from the cluster that the release reaches it, and that its private address is in the egress CIDRs", host, lookupErr))
		return
	}
	checkEgress(values, endpoint, host, addrs, !literal, r)
}

// isClusterHost reports whether the host is a Service of a cluster, which
// the cluster Service peers of the egress policy admit.
func isClusterHost(host string) bool {
	return strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
}

// checkEgress checks that the egress CIDRs of the workloads and of the
// sandbox Jobs cover the private addresses of a source control server. A
// name that this machine resolves can differ from the answer inside the
// cluster, so the result is a warning, and a failure for an IP literal.
func checkEgress(values *chartValues, endpoint scmEndpoint, host string, addrs []netip.Addr, resolved bool, r *report) {
	if !values.Advanced.NetworkPolicy.Enabled {
		r.skip(endpoint.option+" egress", "advanced.networkPolicy.enabled is false: the release adds no egress policy, so the CIDR lists do not apply")
		return
	}
	workloads := uncoveredAddresses(addrs, slices.Concat(values.Advanced.NetworkPolicy.AllowedEgressCIDRs, endpoint.privateCIDRs))
	sandboxes := uncoveredAddresses(addrs, values.Advanced.Jobs.SandboxAllowedEgressCIDRs)
	if len(workloads) == 0 && len(sandboxes) == 0 {
		return
	}
	status := statusFail
	if resolved {
		status = statusWarn
	}
	var gaps []string
	var fixes []string
	if len(workloads) > 0 {
		gaps = append(gaps, "advanced.networkPolicy.allowedEgressCIDRs lacks "+addressList(workloads))
		option := "advanced.networkPolicy.allowedEgressCIDRs"
		if endpoint.server {
			option = endpoint.option[:strings.LastIndex(endpoint.option, ".")] + ".privateCIDRs"
		}
		fixes = append(fixes, "add "+addressList(workloads)+"/32 to "+option)
	}
	if len(sandboxes) > 0 {
		gaps = append(gaps, "advanced.jobs.sandboxAllowedEgressCIDRs lacks "+addressList(sandboxes))
		fixes = append(fixes, "add it to advanced.jobs.sandboxAllowedEgressCIDRs (sandbox Jobs clone from it)")
	}
	r.add(checkResult{check: endpoint.option + " egress", status: status, detail: host + " is on a private address and the egress policies do not admit it: " + strings.Join(gaps, "; "),
		fix: strings.Join(fixes, "; ")})
}

// checkLicense checks that the licence Secret holds a licence that this
// install accepts (checkInstalledLicense), and that the licence allows the
// settings of the release.
func checkLicense(ctx context.Context, k *kube, values *chartValues, r *report) {
	summary, ok := checkInstalledLicense(ctx, k, values, r)
	if ok {
		checkLicenseOptions(summary, values, r)
	}
	checkLicensedSources(ctx, k, summary.SCMProviders, values, r)
}

// checkInstalledLicense checks that the licence Secret holds a licence that
// this install accepts now: signed by a trusted key, naming the install id of
// the release, not past its grace period, and not refused by the licence state
// that the install stored, for example after Nullify revoked it. The Secret
// itself is checked as a reference. ok is true when the check ran and accepted
// the licence: only then does the summary say what the licence allows.
func checkInstalledLicense(ctx context.Context, k *kube, values *chartValues, r *report) (summary LicenseSummary, ok bool) {
	if values.Advanced.Install.TestInstall {
		return LicenseSummary{}, false
	}
	secret := firstNonEmpty(values.License.ExistingSecret, name(k.release, "license"))
	_, data, found, err := readSecret(ctx, k, secret)
	if err != nil {
		r.add(licenseNotChecked(err.Error()))
		return LicenseSummary{}, false
	}
	if !found && values.License.ExistingSecret != "" {
		return LicenseSummary{}, false
	}
	raw := data[licenseSecretKey]
	if len(raw) == 0 {
		detail := fmt.Sprintf("Secret %s has no %s: the install starts without a licence, but no agent run starts until you install one", secret, licenseSecretKey)
		if !found {
			detail = fmt.Sprintf("Secret %s does not exist: the install starts without a licence, but no agent run starts until you install one", secret)
		}
		r.add(checkResult{check: "license", status: statusWarn, detail: detail, fix: "nullify selfhosted license install <license.json> --apply"})
		return LicenseSummary{}, false
	}
	if credential, err := credentialOf(data); err == nil && credential == "" && values.Advanced.Images.PullCredentials.Enabled {
		r.add(checkResult{check: "license credential", status: statusFail,
			detail: fmt.Sprintf("Secret %s has no install credential: image pulls stop when the current registry login expires, and the licence sync fails", secret), fix: missingCredentialFix})
	}
	_, generated, _, err := readSecret(ctx, k, firstNonEmpty(values.Advanced.Secrets.GeneratedSecret, name(k.release, "generated")))
	if err != nil {
		r.add(licenseNotChecked(err.Error()))
		return LicenseSummary{}, false
	}
	installID := strings.TrimSpace(string(generated["install-id"]))
	if installID == "" {
		r.add(checkResult{check: "license", status: statusWarn, detail: "the install id is not known yet, so the licence is not checked against it", fix: secretsInitFix, remedy: remedySecretsInit})
		return LicenseSummary{}, false
	}
	profile := values.InstallProfile()
	signed, err := signedLicenseOf(raw)
	if err != nil && !errors.Is(err, ErrLicenseInvalid) {
		err = fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
	}
	if err != nil {
		r.add(licenseResultFor(LicenseSummary{}, err, installID, time.Now(), profile))
		return LicenseSummary{}, false
	}
	claims, claimsErr := (LicenseBundle{License: signed}).claims()
	if claimsErr == nil && !profile.IsAirgapped() {
		if lp := InstallProfileFromLicense(claims); lp.IsAirgapped() {
			profile = lp
		}
	}
	if claimsErr == nil && claims.InstallID == "" {
		r.add(checkResult{check: "license", status: statusFail, detail: downloadLicense(claims), fix: k.installLicenseFix()})
		return LicenseSummary{}, false
	}
	if k.opts.License == nil {
		if record, err := k.installRecord(ctx); err != nil || record == recordNone {
			r.skip("license", "the release checks the licence in the cluster after install; run nullify selfhosted doctor again then")
			return LicenseSummary{SCMProviders: claims.SCMProviders()}, false
		}
	}
	summary, err = k.licenseAuthority().Verify(ctx, LicenseRequest{
		License: signed, Secret: secret, InstallID: installID, Deployment: deploymentOf(values), Admit: true,
	})
	summary.SCMProviders = claims.SCMProviders()
	if errors.Is(err, ErrLicenseRefused) && claimsErr == nil && summary.ExpiresAt.IsZero() && !claims.ExpiresAt.IsZero() {
		summary.ExpiresAt = claims.ExpiresAt
		if graceDays := max(claims.GraceDays, 0); graceDays > 0 {
			summary.GraceEndsAt = claims.ExpiresAt.AddDate(0, 0, graceDays)
		}
	}
	result := licenseResultFor(summary, err, installID, time.Now(), profile)
	if err == nil && ownLicenseSecret(k, values) {
		result.detail += ". " + licenseNoRenewal
	}
	r.add(result)
	return summary, err == nil && result.status != statusFail
}

// licenceCheckAccess is the access in the release namespace that the licence
// check needs.
const licenceCheckAccess = "the licence check needs get on Secrets and on the api Deployment, create, get and delete on Jobs, " +
	"and get on Pods and their logs, in the namespace of the release"

// licenseNotChecked is the row of a licence that the check could not reach:
// the cluster, not the licence, has the problem.
func licenseNotChecked(reason string) checkResult {
	return checkResult{check: "license", status: statusWarn, detail: "licence not checked: " + reason,
		fix: "correct the cause and run the command again; " + licenceCheckAccess}
}

// readOnlyInstall says what an install does while it does not accept its
// licence.
const readOnlyInstall = "The install is read-only: no new runs start and only administrators can sign in"

// deploymentOf returns the settings of the release that the licence must
// allow.
func deploymentOf(values *chartValues) Deployment {
	return Deployment{
		BillingMode: values.facts.BillingMode,
		AIMode:      values.facts.AIMode,
		BillingURL:  values.facts.BillingURL,
		Products:    values.facts.Products,
		Tenants:     len(values.Advanced.Tenants),
	}
}

func licenseResult(lic LicenseSummary, err error, installID string, now time.Time) checkResult {
	return licenseResultFor(lic, err, installID, now, InstallProfile{})
}

func licenseResultFor(lic LicenseSummary, err error, installID string, now time.Time, profile InstallProfile) checkResult {
	switch {
	case errors.Is(err, ErrLicenseWrongInstall):
		return checkResult{check: "license", status: statusFail, detail: fmt.Sprintf("%v; the install id of this release is %s", err, installID),
			fix: "send that install id to Nullify, then run nullify selfhosted license install <license.json> --apply with the licence you get"}
	case errors.Is(err, ErrLicenseUntrusted):
		return checkResult{check: "license", status: statusFail, detail: err.Error(),
			fix: "the release does not trust the signer of the file: use a licence file that Nullify issued for install id " + installID}
	case errors.Is(err, ErrLicenseRefused):
		detail := err.Error()
		if !lic.ExpiresAt.IsZero() {
			dates := "expired " + lic.ExpiresAt.UTC().Format(time.DateOnly)
			if lic.ExpiresAt.After(now) {
				dates = "expires " + lic.ExpiresAt.UTC().Format(time.DateOnly)
			}
			if !lic.GraceEndsAt.IsZero() && lic.GraceEndsAt.After(lic.ExpiresAt) {
				if !now.Before(lic.GraceEndsAt) {
					dates += ", grace ended " + lic.GraceEndsAt.UTC().Format(time.DateOnly)
				} else {
					dates += ", grace until " + lic.GraceEndsAt.UTC().Format(time.DateOnly)
				}
			}
			detail += " (" + dates + ")"
		}
		return checkResult{check: "license", status: statusFail, detail: detail + ". " + readOnlyInstall,
			fix: licenseRenewFix}
	case errors.Is(err, ErrLicenseInvalid), errors.Is(err, ErrLicenseInstallKey):
		return checkResult{check: "license", status: statusFail, detail: err.Error(), fix: "run nullify selfhosted license install <license.json> --apply with a licence file that Nullify issued for install id " + installID}
	case err != nil:
		return licenseNotChecked(err.Error())
	case lic.IntegrityChecked && lic.IntegrityNote != "":
		fix := "ask Nullify for a new licence of this install, run " + licenseInstallHint
		if !profile.IsAirgapped() {
			fix += ", then let the next usage report reach Nullify"
		}
		return checkResult{check: "license", status: statusFail, detail: fmt.Sprintf("licence %s: %s. %s", lic.ID, lic.IntegrityNote, readOnlyInstall),
			fix: fix}
	case !lic.NotBefore.IsZero() && now.Before(lic.NotBefore):
		return checkResult{check: "license", status: statusFail, detail: fmt.Sprintf("licence %s starts on %s", lic.ID, lic.NotBefore.UTC().Format(time.RFC3339)), fix: "check the cluster clock and licence start date"}
	case !lic.ExpiresAt.IsZero() && !now.Before(lic.ExpiresAt) && (lic.GraceEndsAt.IsZero() || !now.Before(lic.GraceEndsAt)):
		detail := fmt.Sprintf("licence %s expired on %s. %s",
			lic.ID, lic.ExpiresAt.UTC().Format(time.DateOnly), readOnlyInstall)
		if !lic.GraceEndsAt.IsZero() && lic.GraceEndsAt.After(lic.ExpiresAt) {
			detail = fmt.Sprintf("licence %s expired on %s and its grace period ended on %s. %s",
				lic.ID, lic.ExpiresAt.UTC().Format(time.DateOnly), lic.GraceEndsAt.UTC().Format(time.DateOnly), readOnlyInstall)
		}
		return checkResult{check: "license", status: statusFail, detail: detail, fix: licenseRenewFix}
	case !lic.ExpiresAt.IsZero() && !now.Before(lic.ExpiresAt):
		return checkResult{check: "license", status: statusWarn,
			detail: fmt.Sprintf("licence %s expired on %s and runs in its grace period until %s (%s)",
				lic.ID, lic.ExpiresAt.UTC().Format(time.DateOnly), lic.GraceEndsAt.UTC().Format(time.DateOnly), formatDaysRemaining(lic.GraceEndsAt, now, "remaining")),
			fix: licenseRenewFix}
	case !lic.ExpiresAt.IsZero() && lic.ExpiresAt.Sub(now) <= licenseExpiryNotice:
		return checkResult{check: "license", status: statusWarn,
			detail: fmt.Sprintf("licence %s expires on %s (%s)",
				lic.ID, lic.ExpiresAt.UTC().Format(time.DateOnly), formatDaysRemaining(lic.ExpiresAt, now, "remaining")),
			fix: licenseRenewFix}
	case lic.IntegrityNote != "":
		detail := fmt.Sprintf("licence %s names install %s, but the licence state of the install was not checked: %s",
			lic.ID, installID, lic.IntegrityNote)
		if !lic.ExpiresAt.IsZero() {
			detail = fmt.Sprintf("licence %s names install %s and expires on %s (%s), but the licence state of the install was not checked: %s",
				lic.ID, installID, lic.ExpiresAt.UTC().Format(time.DateOnly), formatDaysRemaining(lic.ExpiresAt, now, "remaining"), lic.IntegrityNote)
		}
		return checkResult{check: "license", status: statusWarn,
			detail: detail,
			fix:    "upgrade to a release that checks the licence state, or run nullify selfhosted doctor --in-cluster again"}
	}
	detail := fmt.Sprintf("licence %s names install %s", lic.ID, installID)
	if !lic.ExpiresAt.IsZero() {
		detail = fmt.Sprintf("licence %s names install %s and expires on %s (%s)",
			lic.ID, installID, lic.ExpiresAt.UTC().Format(time.DateOnly), formatDaysRemaining(lic.ExpiresAt, now, "remaining"))
	}
	return checkResult{check: "license", status: statusPass, detail: detail}
}

// sourceSecretKey is a key that the chart reads from a Secret of a source
// control system, by the option that names the Secret.
type sourceSecretKey struct {
	option string
	secretRef
}

// sourceSecretKeys lists the keys of the source control Secrets that the
// values name. The chart mounts each key, so a Pod does not start without it.
func sourceSecretKeys(values *chartValues) []sourceSecretKey {
	var keys []sourceSecretKey
	if gh := values.GitHub; gh.Enabled && gh.ExistingSecret != "" {
		for _, key := range []string{"private-key", "webhook-secret", "client-secret"} {
			keys = append(keys, sourceSecretKey{"github.existingSecret", secretRef{Name: gh.ExistingSecret, Key: key}})
		}
	}
	if gitlab := values.Advanced.SCM.GitLab; gitlab.Enabled && gitlab.ExistingSecret != "" {
		for _, key := range []string{"token", "webhook-secret"} {
			keys = append(keys, sourceSecretKey{"advanced.scm.gitlab.existingSecret", secretRef{Name: gitlab.ExistingSecret, Key: key}})
		}
	}
	if integration := values.Advanced.Integrations.GitLab; integration.ExistingSecret != "" {
		keys = append(keys, sourceSecretKey{"advanced.integrations.gitlab.existingSecret", secretRef{Name: integration.ExistingSecret, Key: "client-secret"}})
	}
	return keys
}

func checkLicenseOptions(lic LicenseSummary, values *chartValues, r *report) {
	p := values.InstallProfile()
	if lic.TenantLimit > 0 && len(values.Advanced.Tenants) > lic.TenantLimit {
		r.fail("license tenants", fmt.Sprintf("%d configured organizations exceed the licence limit of %d", len(values.Advanced.Tenants), lic.TenantLimit))
	}
	if p.BillingMode == "" {
		r.warn("license options", "this chart does not report its effective billing and product settings")
		return
	}

	for _, problem := range lic.Problems {
		r.fail(problem.Check, problem.Detail)
	}
	if !p.UsesNullifyGateway() && lic.InstallPublicKey == "" {
		switch p.BillingMode {
		case BillingModeRemote:
			r.fail("license signing", "remote billing requires the installation public key")
		case BillingModeLocal:
			r.warn("license signing", "usage reporting requires the installation public key")
		}
	}

	var excluded []string
	for _, name := range values.facts.Products {
		if !slices.Contains(lic.Products, name) {
			excluded = append(excluded, name)
		}
	}
	if len(excluded) > 0 {
		r.warn("license products", "the licence excludes these enabled products: "+strings.Join(excluded, ", "))
	}
}
