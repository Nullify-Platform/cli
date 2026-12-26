package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func valuesFrom(t *testing.T, document string) *chartValues {
	t.Helper()
	var raw map[string]any
	require.NoError(t, json.Unmarshal([]byte(document), &raw))
	values, err := decodeValues(raw)
	require.NoError(t, err)
	return values
}

func TestCheckSourceControl(t *testing.T) {
	const gitlab = `"advanced":{"tenant":{"provider":"GitLab","gitlab":{"groupId":"9"}},"scm":{"gitlab":{"enabled":true,"baseURL":%q}}`
	tests := []struct {
		name   string
		values string
		want   []checkResult
	}{
		{name: "no source control system",
			values: `{"github":{"enabled":false},"advanced":{}}`,
			want: []checkResult{{check: "source control", status: statusFail, detail: "no source control system is enabled: nobody can onboard a tenant",
				fix: "set github.enabled, advanced.scm.gitlab.enabled, advanced.scm.azureDevOps.enabled, advanced.scm.bitbucket.enabled (Bitbucket Cloud), or a Bitbucket or Azure tenant (Bitbucket Data Center, Azure DevOps Server) " +
					"(see the source control page of https://docs.nullify.ai/self-hosted)"}}},
		{name: "a Bitbucket Data Center tenant needs no Bitbucket Cloud values and no bitbucket.org probe",
			values: `{"github":{"enabled":false},"advanced":{"tenant":{"provider":"Bitbucket","bitbucket":{"workspaceId":"example-datacenter"}},
				"scm":{"bitbucket":{"enabled":false,"baseURL":"https://bitbucket.org"},"bitbucketDataCenter":{"hosts":["10.20.0.9"],"privateCIDRs":["10.20.0.0/24"]}},
				"trust":{"caConfigMap":"bitbucket-ca"},"networkPolicy":{"enabled":true},"jobs":{"sandboxAllowedEgressCIDRs":["10.20.0.0/24"]}}}`,
			want: []checkResult{{check: "source control", status: statusPass,
				detail: "tenant Bitbucket-example-datacenter on Bitbucket Data Center: connect the server in the web app (Settings, Connectors)"}}},
		{name: "Azure DevOps Server outside its private ranges",
			values: `{"github":{"enabled":false},"advanced":{"tenant":{"provider":"Azure","azureDevOps":{"organizationId":"o"}},
				"scm":{"azureDevOpsServer":{"hosts":["10.30.0.9"],"privateCIDRs":["10.20.0.0/24"]}},
				"trust":{"caConfigMap":"azure-devops-ca"},"networkPolicy":{"enabled":true},"jobs":{"sandboxAllowedEgressCIDRs":["10.30.0.0/24"]}}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant Azure-o on Azure DevOps Server: connect the collection in the web app (Settings, Connectors)"},
				{check: "advanced.scm.azureDevOpsServer.hosts[0] egress", status: statusFail,
					detail: "10.30.0.9 is on a private address and the egress policies do not admit it: advanced.networkPolicy.allowedEgressCIDRs lacks 10.30.0.9",
					fix:    "add 10.30.0.9/32 to advanced.scm.azureDevOpsServer.privateCIDRs"}}},
		{name: "a server that the values do not name",
			values: `{"github":{"enabled":false},"advanced":{"tenant":{"provider":"Bitbucket","bitbucket":{"workspaceId":"dc"}}}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant Bitbucket-dc on Bitbucket Data Center: connect the server in the web app (Settings, Connectors)"},
				{check: "advanced.scm.bitbucketDataCenter.hosts", status: statusFail, detail: "empty: nobody can connect the server, and no sandbox can clone from it",
					fix: "set it to the DNS names of the server, and its privateCIDRs to the ranges of these names"}}},
		{name: "a Bitbucket Cloud tenant is not probed either",
			values: `{"github":{"enabled":false},"advanced":{"tenant":{"provider":"Bitbucket","bitbucket":{"workspaceId":"{x}"}},
				"scm":{"bitbucket":{"enabled":true,"baseURL":"https://bitbucket.org"}}}}`,
			want: []checkResult{{check: "source control", status: statusPass, detail: "tenant Bitbucket-{x}"}}},
		{name: "a GitLab tenant without GitLab",
			values: `{"github":{"enabled":true},"advanced":{"tenant":{"provider":"GitLab"}}}`,
			want: []checkResult{{check: "advanced.tenant.provider", status: statusFail, detail: "GitLab is the tenant provider, but that source control system is not enabled",
				fix: "enable it, or set advanced.tenant.provider to an enabled system"}}},
		{name: "a GitLab tenant without a group",
			values: `{"github":{"enabled":false},"advanced":{"tenant":{"provider":"GitLab"},"scm":{"gitlab":{"enabled":true}}}}`,
			want: []checkResult{{check: "advanced.tenant.gitlab.groupId", status: statusFail, detail: "empty: the install has no tenant",
				fix: "set it to the id of your top-level group, workspace or organization"}}},
		{name: "GitLab over http",
			values: `{"github":{"enabled":false},` + fmt.Sprintf(gitlab, "http://10.20.0.10") + `}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant GitLab-9"},
				{check: "advanced.scm.gitlab.baseURL", status: statusFail, detail: "http://10.20.0.10 is not https: tokens and webhook secrets would cross the network in the clear", fix: "serve the server over https and set its https URL"}}},
		{name: "GitLab on a private address with no CA and no egress",
			values: `{"github":{"enabled":false},` + fmt.Sprintf(gitlab, "https://10.20.0.10") + `,"networkPolicy":{"enabled":true}}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant GitLab-9"},
				{check: "advanced.trust.caConfigMap", status: statusWarn, detail: "10.20.0.10 is on a private network: its certificate usually comes from a private CA, which the install does not trust",
					fix: "put the CA certificate in a ConfigMap with a ca.crt key and set advanced.trust.caConfigMap"},
				{check: "advanced.scm.gitlab.baseURL egress", status: statusFail,
					detail: "10.20.0.10 is on a private address and the egress policies do not admit it: advanced.networkPolicy.allowedEgressCIDRs lacks 10.20.0.10; advanced.jobs.sandboxAllowedEgressCIDRs lacks 10.20.0.10",
					fix:    "add 10.20.0.10/32 to advanced.networkPolicy.allowedEgressCIDRs; add it to advanced.jobs.sandboxAllowedEgressCIDRs (sandbox Jobs clone from it)"}}},
		{name: "GitLab on a private address with the workloads covered and the sandboxes not",
			values: `{"github":{"enabled":false},` + fmt.Sprintf(gitlab, "https://10.20.0.10") + `,"trust":{"caConfigMap":"gitlab-ca"},"networkPolicy":{"enabled":true,"allowedEgressCIDRs":["10.20.0.0/24"]}}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant GitLab-9"},
				{check: "advanced.scm.gitlab.baseURL egress", status: statusFail,
					detail: "10.20.0.10 is on a private address and the egress policies do not admit it: advanced.jobs.sandboxAllowedEgressCIDRs lacks 10.20.0.10",
					fix:    "add it to advanced.jobs.sandboxAllowedEgressCIDRs (sandbox Jobs clone from it)"}}},
		{name: "GitLab on a private address with everything set",
			values: `{"github":{"enabled":false},` + fmt.Sprintf(gitlab, "https://10.20.0.10") + `,"trust":{"caConfigMap":"gitlab-ca"},"networkPolicy":{"enabled":true,"allowedEgressCIDRs":["10.20.0.10/32"]},"jobs":{"sandboxAllowedEgressCIDRs":["10.20.0.0/16"]}}}`,
			want:   []checkResult{{check: "source control", status: statusPass, detail: "tenant GitLab-9"}}},
		{name: "GitLab in the cluster",
			values: `{"github":{"enabled":false},` + fmt.Sprintf(gitlab, "https://gitlab-webservice-default.gitlab.svc:8181") + `}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant GitLab-9"},
				{check: "advanced.scm.gitlab.baseURL", status: statusPass, detail: "gitlab-webservice-default.gitlab.svc is a Service of the cluster"}}},
		{name: "the egress CIDRs do not apply without the network policy",
			values: `{"github":{"enabled":false},` + fmt.Sprintf(gitlab, "https://10.20.0.10") + `,"trust":{"caConfigMap":"gitlab-ca"}}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "tenant GitLab-9"},
				{check: "advanced.scm.gitlab.baseURL egress", status: statusSkip, detail: "advanced.networkPolicy.enabled is false: the release adds no egress policy, so the CIDR lists do not apply"}}},
		{name: "tenants replace the one tenant checks",
			values: `{"github":{"enabled":true},"advanced":{"tenant":{"provider":"GitLab"},"scm":{"gitlab":{"enabled":true,"baseURL":"https://gitlab.gitlab.svc"}},
				"tenants":[{"provider":"GitHub","githubOwnerId":42,"signIn":{"groups":["a"]}},{"provider":"GitLab","gitlabGroupId":9,"signIn":{"emailDomains":["example.com"]}}]}}`,
			want: []checkResult{
				{check: "source control", status: statusPass, detail: "2 tenants"},
				{check: "advanced.scm.gitlab.baseURL", status: statusPass, detail: "gitlab.gitlab.svc is a Service of the cluster"}}},
		{name: "tenants with a missing provider, id and signIn",
			values: `{"github":{"enabled":true},"advanced":{"tenants":[{"provider":"GitHub","githubOwnerId":42},{"provider":"GitLab","gitlabGroupId":9,"signIn":{"groups":["a"]}},{"provider":"Bitbucket","bitbucketWorkspaceId":"{x}","signIn":{"groups":["a"]}},{"provider":"Azure","signIn":{"groups":["a"]}},{"signIn":{"groups":["a"]}}]}}`,
			want: []checkResult{
				{check: "advanced.tenants[0].signIn", status: statusFail, detail: "missing: with more than one tenant, every tenant needs a rule for who may sign in", fix: "set signIn.groups or signIn.emailDomains"},
				{check: "advanced.tenants[1]", status: statusFail, detail: "GitLab is the provider of the tenant, but that source control system is not enabled", fix: "enable it, or set provider to an enabled system"},
				{check: "advanced.tenants[3].azureOrganizationId", status: statusFail, detail: "empty: the tenant has no owner", fix: "set it to the id of your top-level group, workspace or organization"},
				{check: "advanced.tenants[4]", status: statusFail, detail: `"" is not a tenant provider`, fix: "set provider to GitHub, GitLab, Bitbucket or Azure"},
				{check: "advanced.scm.bitbucketDataCenter.hosts", status: statusFail, detail: "empty: nobody can connect the server, and no sandbox can clone from it",
					fix: "set it to the DNS names of the server, and its privateCIDRs to the ranges of these names"},
				{check: "advanced.scm.azureDevOpsServer.hosts", status: statusFail, detail: "empty: nobody can connect the server, and no sandbox can clone from it",
					fix: "set it to the DNS names of the server, and its privateCIDRs to the ranges of these names"}}},
		{name: "a tenant with no owner id",
			values: `{"github":{"enabled":true},"advanced":{"tenants":[{"provider":"GitHub"}]}}`,
			want:   []checkResult{{check: "advanced.tenants[0].githubOwnerId", status: statusFail, detail: "empty: the tenant has no owner", fix: "set it to the id of your top-level group, workspace or organization"}}},
		{name: "a test install is not checked",
			values: `{"github":{"enabled":false},"advanced":{"install":{"testInstall":true}}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &report{table: true}

			checkSourceControl(t.Context(), valuesFrom(t, tt.values), r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

func TestSourceSecretKeys(t *testing.T) {
	values := valuesFrom(t, `{"github":{"enabled":true,"existingSecret":"nullify-github-app"},"advanced":{"scm":{"gitlab":{"enabled":true,"existingSecret":"nullify-gitlab"}},"integrations":{"gitlab":{"clientId":"id","existingSecret":"nullify-gitlab-oauth"}}}}`)

	require.Equal(t, []sourceSecretKey{
		{"github.existingSecret", secretRef{Name: "nullify-github-app", Key: "private-key"}},
		{"github.existingSecret", secretRef{Name: "nullify-github-app", Key: "webhook-secret"}},
		{"github.existingSecret", secretRef{Name: "nullify-github-app", Key: "client-secret"}},
		{"advanced.scm.gitlab.existingSecret", secretRef{Name: "nullify-gitlab", Key: "token"}},
		{"advanced.scm.gitlab.existingSecret", secretRef{Name: "nullify-gitlab", Key: "webhook-secret"}},
		{"advanced.integrations.gitlab.existingSecret", secretRef{Name: "nullify-gitlab-oauth", Key: "client-secret"}},
	}, sourceSecretKeys(values))
	require.Equal(t, "nullify-gitlab-oauth", values.referencedSecrets()["advanced.integrations.gitlab.existingSecret"])
}

func TestMissingObjectFix(t *testing.T) {
	tests := []struct {
		option, kind, want string
	}{
		{"advanced.scm.gitlab.existingSecret", "secret", "kubectl --context prod --namespace nullify create secret generic nullify-gitlab --from-file=token=<file with the group or personal access token> --from-file=webhook-secret=<file with a secret you choose> (a file keeps the value out of the shell history; remove it after); nullify selfhosted secrets init makes only the Secrets that Nullify owns"},
		{"license.existingSecret", "secret", "nullify selfhosted license install <license.json> --apply makes it from the licence file of this install"},
		{"tls.certManagerIssuer", "clusterissuer.cert-manager.io", "install cert-manager and create the ClusterIssuer, or set tls.mode to secret or upstream"},
	}
	for _, tt := range tests {
		t.Run(tt.option, func(t *testing.T) {
			require.Equal(t, tt.want, missingObjectFix(testKube(), tt.option, tt.kind, "nullify-gitlab"))
		})
	}
}

func TestLicenseResult(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	summary := func(expires time.Time) LicenseSummary {
		return LicenseSummary{ID: "lic-1", Customer: "acme", InstallID: "install-a", NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: expires, GraceEndsAt: expires.AddDate(0, 0, 14)}
	}
	tests := []struct {
		name       string
		summary    LicenseSummary
		err        error
		wantStatus string
		wantDetail string
		wantFix    string
	}{
		{name: "valid", summary: summary(now.AddDate(1, 0, 0)), wantStatus: statusPass, wantDetail: "licence lic-1 names install install-a and expires on 2027-12-07 (365 days remaining)"},
		{name: "another install", err: fmt.Errorf("%w: licence lic-1 names install \"install-b\"", ErrLicenseWrongInstall), wantStatus: statusFail,
			wantDetail: `the licence is for another install: licence lic-1 names install "install-b"; the install id of this release is install-a`,
			wantFix:    "send that install id to Nullify, then run nullify selfhosted license install <license.json> --apply with the licence you get"},
		{name: "an untrusted signer", err: fmt.Errorf("%w: key k2", ErrLicenseUntrusted), wantStatus: statusFail,
			wantDetail: "no trusted licence key signed the licence: key k2",
			wantFix:    "the release does not trust the signer of the file: use a licence file that Nullify issued for install id install-a"},
		{name: "in the grace period", summary: summary(now.AddDate(0, 0, -3)), wantStatus: statusWarn,
			wantDetail: "licence lic-1 expired on 2026-12-04 and runs in its grace period until 2026-12-18 (11 days remaining)",
			wantFix:    "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "past the grace period", summary: summary(now.AddDate(0, 0, -30)), wantStatus: statusFail,
			wantDetail: "licence lic-1 expired on 2026-11-07 and its grace period ended on 2026-11-21. " +
				"The install is read-only: no new runs start and only administrators can sign in",
			wantFix: "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "expires soon", summary: summary(now.AddDate(0, 0, 10)), wantStatus: statusWarn,
			wantDetail: "licence lic-1 expires on 2026-12-17 (10 days remaining)",
			wantFix:    "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "expires in exactly 30 days", summary: summary(now.AddDate(0, 0, 30)), wantStatus: statusWarn,
			wantDetail: "licence lic-1 expires on 2027-01-06 (30 days remaining)",
			wantFix:    "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "zero expiry and grace dates", summary: LicenseSummary{ID: "lic-1", Customer: "acme", InstallID: "install-a"}, wantStatus: statusPass,
			wantDetail: "licence lic-1 names install install-a"},
		{name: "valid with zero grace end", summary: LicenseSummary{ID: "lic-1", Customer: "acme", InstallID: "install-a", NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, 90)}, wantStatus: statusPass,
			wantDetail: "licence lic-1 names install install-a and expires on 2027-03-07 (90 days remaining)"},
		{name: "expired with zero grace period", summary: LicenseSummary{ID: "lic-1", Customer: "acme", InstallID: "install-a", NotBefore: now.AddDate(-1, 0, 0), ExpiresAt: now.AddDate(0, 0, -30)}, wantStatus: statusFail,
			wantDetail: "licence lic-1 expired on 2026-11-07. " +
				"The install is read-only: no new runs start and only administrators can sign in",
			wantFix: "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "revoked by the stored licence state",
			summary: func() LicenseSummary {
				s := summary(now.AddDate(1, 0, 0))
				s.IntegrityChecked, s.IntegrityNote = true, "licence revoked: Nullify refused the usage report of this installation at 2026-12-06T22:48:51Z"
				return s
			}(),
			wantStatus: statusFail,
			wantDetail: "licence lic-1: licence revoked: Nullify refused the usage report of this installation at 2026-12-06T22:48:51Z. " +
				"The install is read-only: no new runs start and only administrators can sign in",
			wantFix: "ask Nullify for a new licence of this install, run nullify selfhosted license install <license.json> --apply, then let the next usage report reach Nullify"},
		{name: "refused by the install", err: fmt.Errorf("%w: licence lic-1 is revoked. Next: ask Nullify for a new licence of this install", ErrLicenseRefused), wantStatus: statusFail,
			wantDetail: "the install does not accept the licence: licence lic-1 is revoked. Next: ask Nullify for a new licence of this install. " +
				"The install is read-only: no new runs start and only administrators can sign in",
			wantFix: "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "refused expired with dates", summary: summary(now.AddDate(0, 0, -30)), err: fmt.Errorf("%w: licence lic-1 expired", ErrLicenseRefused), wantStatus: statusFail,
			wantDetail: "the install does not accept the licence: licence lic-1 expired (expired 2026-11-07, grace ended 2026-11-21). " +
				"The install is read-only: no new runs start and only administrators can sign in",
			wantFix: "Ask Nullify for a new licence, then run nullify selfhosted license install <license.json> --apply"},
		{name: "a check job that cannot run", err: errors.New(`create Job nullify-license-verify-1: jobs.batch is forbidden: User "ops" cannot create resource "jobs"`),
			wantStatus: statusWarn,
			wantDetail: `licence not checked: create Job nullify-license-verify-1: jobs.batch is forbidden: User "ops" cannot create resource "jobs"`,
			wantFix: "correct the cause and run the command again; the licence check needs get on Secrets and on the api Deployment, create, get and delete on Jobs, " +
				"and get on Pods and their logs, in the namespace of the release"},
		{name: "a licence file that is not valid", err: fmt.Errorf("%w: not a licence bundle", ErrLicenseInvalid), wantStatus: statusFail,
			wantDetail: "the licence is not valid: not a licence bundle",
			wantFix:    "run nullify selfhosted license install <license.json> --apply with a licence file that Nullify issued for install id install-a"},
		{name: "licence state not checked",
			summary: func() LicenseSummary {
				s := summary(now.AddDate(1, 0, 0))
				s.IntegrityNote = "the stored licence state was not read"
				return s
			}(),
			wantStatus: statusWarn,
			wantDetail: "licence lic-1 names install install-a and expires on 2027-12-07 (365 days remaining), but the licence state of the install was not checked: the stored licence state was not read",
			wantFix:    "upgrade to a release that checks the licence state, or run nullify selfhosted doctor --in-cluster again"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := licenseResult(tt.summary, tt.err, "install-a", now)

			require.Equal(t, checkResult{check: "license", status: tt.wantStatus, detail: tt.wantDetail, fix: tt.wantFix}, got)
		})
	}
}

func TestLicenseResultIntegrityFixByProfile(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	summary := LicenseSummary{
		ID:               "lic-1",
		Customer:         "acme",
		InstallID:        "install-a",
		NotBefore:        now.AddDate(-1, 0, 0),
		ExpiresAt:        now.AddDate(1, 0, 0),
		IntegrityChecked: true,
		IntegrityNote:    "licence state verification failed",
	}

	tests := []struct {
		name           string
		billingMode    string
		wantFix        string
		wantNotContain string
	}{
		{
			name:        "connected install includes usage report hint",
			billingMode: "local",
			wantFix:     "ask Nullify for a new licence of this install, run nullify selfhosted license install <license.json> --apply, then let the next usage report reach Nullify",
		},
		{
			name:           "air-gapped install omits usage report hint",
			billingMode:    "offline",
			wantFix:        "ask Nullify for a new licence of this install, run nullify selfhosted license install <license.json> --apply",
			wantNotContain: "then let the next usage report reach Nullify",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{facts: chartFacts{BillingMode: tt.billingMode}}
			got := licenseResultFor(summary, nil, "install-a", now, values.InstallProfile())

			require.Equal(t, statusFail, got.status)
			require.Equal(t, tt.wantFix, got.fix)
			if tt.wantNotContain != "" {
				require.NotContains(t, got.fix, tt.wantNotContain)
			}
		})
	}
}

func TestCheckInstalledLicenseAirgappedWithoutFacts(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		claims         LicenseClaims
		wantFix        string
		wantNotContain string
	}{
		{
			name: "air-gapped licence Secret omits usage report hint even without chart facts",
			claims: LicenseClaims{
				ID:           "lic-air",
				Customer:     "acme",
				InstallID:    "install-a",
				Connectivity: "airgapped",
				ExpiresAt:    now.AddDate(1, 0, 0),
			},
			wantFix:        "ask Nullify for a new licence of this install, run nullify selfhosted license install <license.json> --apply",
			wantNotContain: "then let the next usage report reach Nullify",
		},
		{
			name: "connected licence Secret keeps usage report hint without chart facts",
			claims: LicenseClaims{
				ID:           "lic-conn",
				Customer:     "acme",
				InstallID:    "install-a",
				Connectivity: "connected",
				ExpiresAt:    now.AddDate(1, 0, 0),
			},
			wantFix: "ask Nullify for a new licence of this install, run nullify selfhosted license install <license.json> --apply, then let the next usage report reach Nullify",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := licenseDocument(t, tt.claims)
			bundle, err := LicenseBundle{License: doc, Credential: "cred"}.encode()
			require.NoError(t, err)
			secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{licenseSecretKey: bundle})})
			require.NoError(t, err)
			generated, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"install-id": []byte("install-a")})})
			require.NoError(t, err)

			fakeTools(t, []response{
				{match: "kubectl * get secret nullify-license *", out: string(secret)},
				{match: "kubectl * get secret nullify-generated *", out: string(generated)},
			})
			authority := &fakeAuthority{summary: LicenseSummary{
				ID:               tt.claims.ID,
				InstallID:        "install-a",
				ExpiresAt:        now.AddDate(1, 0, 0),
				IntegrityChecked: true,
				IntegrityNote:    "licence state verification failed",
			}}
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, opts: Options{License: authority}}
			r := &report{table: true}

			_, ok := checkInstalledLicense(t.Context(), k, &chartValues{}, r)

			require.False(t, ok)
			require.Len(t, r.results, 1)
			require.Equal(t, statusFail, r.results[0].status)
			require.Equal(t, tt.wantFix, r.results[0].fix)
			if tt.wantNotContain != "" {
				require.NotContains(t, r.results[0].fix, tt.wantNotContain)
			}
		})
	}
}

func TestCheckLicense(t *testing.T) {
	tests := []struct {
		name       string
		secret     string
		existing   string
		wantStatus string
		wantDetail string
	}{
		{name: "a Secret that is not there yet only warns", secret: "", wantStatus: statusWarn,
			wantDetail: "Secret nullify-license does not exist: the install starts without a licence, but no agent run starts until you install one"},
		{name: "a Secret without the licence key only warns", secret: `{"data":{"other":"eA=="}}`, wantStatus: statusWarn,
			wantDetail: "Secret nullify-license has no license.json: the install starts without a licence, but no agent run starts until you install one"},
		{name: "a Secret that the values name is left to the reference check", secret: "", existing: "mine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl * get secret *", out: tt.secret}})
			r := &report{table: true}
			values := &chartValues{}
			values.License.ExistingSecret = tt.existing
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			checkLicense(t.Context(), k, values, r)

			if tt.wantStatus == "" {
				require.Empty(t, r.results)
				return
			}
			require.Equal(t, []checkResult{{check: "license", status: tt.wantStatus, detail: tt.wantDetail, fix: "nullify selfhosted license install <license.json> --apply"}}, r.results)
		})
	}
}

func TestLicenseOptions(t *testing.T) {
	lic := LicenseSummary{Products: []string{"sast"}, TenantLimit: 1}
	values := chartValues{facts: chartFacts{Products: []string{"sast", "sca"}, BillingMode: "offline", AIMode: "byo"}}
	r := report{table: true}
	checkLicenseOptions(lic, &values, &r)
	require.Equal(t, []checkResult{{check: "license products", status: statusWarn, detail: "the licence excludes these enabled products: sca"}}, r.results)

	values.Advanced.Tenants = make([]tenantEntry, 2)
	values.facts = chartFacts{BillingMode: "remote", AIMode: "nullifyGateway", BillingURL: "https://other.example.org"}
	lic.Problems = []LicenseProblem{{Check: "license origin", Detail: "the licence names another billing origin"}, {Check: "license gateway", Detail: "the licence does not allow the Nullify gateway"}}
	r = report{table: true}
	checkLicenseOptions(lic, &values, &r)
	require.Equal(t, 3, r.failed)
	require.Equal(t, "license tenants", r.results[0].check)
	require.Equal(t, "license origin", r.results[1].check)
	require.Equal(t, "license gateway", r.results[2].check)
}

func TestLicenseOptionsSigningKey(t *testing.T) {
	for _, tt := range []struct {
		name    string
		key     string
		billing string
		ai      string
		want    []checkResult
	}{
		{name: "remote billing with a key", key: "install", billing: "remote", ai: "byo"},
		{name: "remote billing without a key", billing: "remote", ai: "byo", want: []checkResult{{check: "license signing", status: statusFail, detail: "remote billing requires the installation public key"}}},
		{name: "local billing without a key", billing: "local", ai: "byo", want: []checkResult{{check: "license signing", status: statusWarn, detail: "usage reporting requires the installation public key"}}},
		{name: "offline billing without a key", billing: "offline", ai: "byo"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lic := LicenseSummary{InstallPublicKey: tt.key}
			values := chartValues{facts: chartFacts{BillingMode: tt.billing, AIMode: tt.ai}}
			r := report{table: true}
			checkLicenseOptions(lic, &values, &r)
			require.Equal(t, tt.want, r.results)
		})
	}
}

// fakeAuthority is a LicenseAuthority with a fixed answer.
type fakeAuthority struct {
	summary  LicenseSummary
	err      error
	requests []LicenseRequest
}

func (f *fakeAuthority) Verify(_ context.Context, req LicenseRequest) (LicenseSummary, error) {
	f.requests = append(f.requests, req)
	return f.summary, f.err
}

func TestCheckPublicGitHubToken(t *testing.T) {
	const enterprise = `{"features":{"scpm":true},"github":{"enabled":true,"baseURL":"https://github.example.com"}`
	for _, tt := range []struct {
		name, values string
		want         []string
	}{
		{name: "GitHub Enterprise Server without a token", values: enterprise + `}`, want: []string{statusWarn}},
		{name: "GitHub Enterprise Server with a token", values: enterprise + `,"advanced":{"scpm":{"publicGitHubToken":{"existingSecret":"public-github"}}}}`, want: []string{statusPass}},
		{name: "air-gapped", values: enterprise + `,"advanced":{"airGapped":true}}`},
		{name: "public lookups off", values: enterprise + `,"advanced":{"publicLookups":false}}`},
		{name: "github.com", values: `{"features":{"scpm":true},"github":{"enabled":true}}`},
		{name: "supply chain scans off", values: `{"github":{"enabled":true,"baseURL":"https://github.example.com"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)
			r := &report{table: true}

			checkPublicGitHubToken(values, r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.status)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestTenants(t *testing.T) {
	tests := []struct {
		name, values string
		want         []installTenant
	}{
		{name: "one GitHub organization", values: `{"github":{"ownerId":42,"ownerType":"User"},"advanced":{"tenant":{"provider":"GitHub"}}}`,
			want: []installTenant{{id: "GitHub-42", name: "GitHub-42", provider: "GitHub", ownerID: "42", ownerType: "User"}}},
		{name: "one GitLab group", values: `{"github":{"ownerType":"Organization"},"advanced":{"tenant":{"provider":"GitLab","gitlab":{"groupId":7}}}}`,
			want: []installTenant{{id: "GitLab-7", name: "GitLab-7", provider: "GitLab", ownerID: "7"}}},
		{name: "several organizations", values: `{"github":{"ownerType":"Organization"},"advanced":{"tenant":{"provider":"GitHub"},"tenants":[
			{"provider":"GitHub","githubOwnerId":42,"displayName":"Acme"},
			{"provider":"GitHub","githubOwnerId":43,"displayName":"Labs","ownGitHubApp":true},
			{"provider":"Bitbucket","bitbucketWorkspaceId":"{0f-1}"},
			{"provider":"Azure","azureOrganizationId":"AB-1"}]}}`,
			want: []installTenant{
				{id: "GitHub-42", name: "Acme", provider: "GitHub", ownerID: "42"},
				{id: "GitHub-43", name: "Labs", provider: "GitHub", ownerID: "43", ownApp: true},
				{id: "Bitbucket-0f-1", name: "Bitbucket-0f-1", provider: "Bitbucket", ownerID: "0f-1"},
				{id: "Azure-ab-1", name: "Azure-ab-1", provider: "Azure", ownerID: "ab-1"},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var values chartValues
			require.NoError(t, json.Unmarshal([]byte(tt.values), &values))

			require.Equal(t, tt.want, values.tenants())
		})
	}
}
