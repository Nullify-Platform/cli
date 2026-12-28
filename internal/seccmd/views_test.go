package seccmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

func TestReadViews(t *testing.T) {
	tests := []struct {
		name    string
		repo    string
		run     func(*Service) (Result, error)
		routes  []route
		want    string
		wantErr error
	}{
		{
			name: "vulnerability with open findings",
			run:  func(s *Service) (Result, error) { return s.Vuln(context.Background(), "cve-2022-0155") },
			routes: []route{
				ok("GET", "/sca/vulnerabilities/CVE-2022-0155", fixture(t, "vuln.json")),
				ok("GET", "/sca/vulnerabilities/CVE-2022-0155/packages", fixture(t, "vuln_packages.json")),
				ok("GET", "/sca/vulnerabilities/CVE-2022-0155/findings", fixture(t, "vuln_findings.json")),
			},
			want: "CVE-2022-0155: Exposure of Private Personal Information to an Unauthorized Actor in follow-redirects/follow-redirects\n" +
				"CVSS 3.0 8.0. EPSS 2.61% (percentile 86). CWE-359. published 2022-01-10.\n" +
				"follow-redirects is vulnerable to Exposure of Private Personal Information to an Unauthorized Actor\n\n" +
				"Your organisation: affected. 143 open findings in 143 repositories, 0 reachable, 143 with a fix.\n\n" +
				"Affected packages\n" +
				"- npm follow-redirects 1.14.1: fixed in 1.14.7, 143 findings\n\n" +
				"Open findings\n" +
				"01KNJGND1ZYF3C481AE7EPQ32C  IMPORTANT     data-pipeline-1775516335  follow-redirects 1.14.1 -> v1.15.6\n" +
				"01KNK7VP68NKVXBJCB29W52CJD  IMPORTANT     data-pipeline-1775540563  follow-redirects 1.14.1 -> v1.15.6\n" +
				"141 more open findings.\n\n" +
				"Advisory: https://github.com/CVEProject/cvelistV5/tree/main/cves/2022/0xxx/CVE-2022-0155.json",
		},
		{
			name:    "a GHSA id, which the vulnerability routes do not accept",
			run:     func(s *Service) (Result, error) { return s.Vuln(context.Background(), "GHSA-jfh8-c2jp-5v3q") },
			wantErr: ErrUsage,
		},
		{
			name:    "not a vulnerability ID",
			run:     func(s *Service) (Result, error) { return s.Vuln(context.Background(), "../admin") },
			wantErr: ErrUsage,
		},
		{
			name:   "threat investigations",
			run:    func(s *Service) (Result, error) { return s.Threats(context.Background(), "") },
			routes: []route{ok("GET", "/manager/threat-investigations", fixture(t, "threats.json"))},
			want: "53 threat investigations, latest first:\n" +
				"01M44W9Z0ZNX7V96GB5J0AYER7  INVESTIGATED  CRITICAL Malicious Package in exprss (npm typosquat of Express)  (0 affected repositories)\n" +
				"01M44H878E8W56NT2SR967EZTX  INVESTIGATED  MEDIUM   minimist Prototype Pollution (CVE-2020-7598)  (2 affected repositories)\n" +
				"51 more. nullify threat list --limit 100 lists more.",
		},
		{
			name:   "memories that match a query",
			run:    func(s *Service) (Result, error) { return s.Memories(context.Background(), "VPN") },
			routes: []route{ok("POST", "/context/memories/search", `{"results":[{"memory":`+memoryJSON+`,"score":1.2}],"count":1}`)},
			want: "Memories that match \"VPN\":\n" +
				"- [KNOWLEDGE] Q: How is data classified for repository #49? I need this to triage its findings correctly. A: Repository #49 is an internal admin console, accessible via VPN only. Data classification: internal-only… (ctxclar:4f6a5a77227eb86b1f93211e13ce8bfb, 2026-07-09)",
		},
		{
			name: "SBOM of the repository",
			repo: "acme/go-webapp-sample",
			run:  func(s *Service) (Result, error) { return s.SBOM(context.Background(), "") },
			routes: []route{
				ok("GET", "/admin/repositories", fixture(t, "repositories.json")),
				ok("GET", "/context/sboms/tree", fixture(t, "sbom_tree.json")),
			},
			want: "SBOM of acme/go-webapp-sample: 1 project, latest at commit 5284a20bbadf on 2026-11-27.\n" +
				"- 01HK153X0090TF6K40F3F3ZBPF (3 commits with an SBOM)\n" +
				"nullify sbom get downloads the documents.",
		},
		{
			name:   "no pentests",
			run:    func(s *Service) (Result, error) { return s.Pentest(context.Background(), "") },
			routes: []route{ok("GET", "/dast/pentest/scans", `{"scans":[],"nextToken":"","totalCount":0,"filtersApplied":true}`)},
			want:   "No pentests yet.\nRun /pentest <application id> for the readiness and estimate of an application. To request a pentest, use the Pentests page of the Nullify dashboard.",
		},
		{
			name: "readiness of an application",
			run:  func(s *Service) (Result, error) { return s.Pentest(context.Background(), "01KXH83DVSSCRA1PF9NER6H813") },
			routes: []route{
				ok("GET", "/dast/pentest/applications/01KXH83DVSSCRA1PF9NER6H813", `{"application":{"allowMutationTesting":false,"id":"01KXH83DVSSCRA1PF9NER6H813","targets":[],"credentialIds":[]}}`),
				ok("GET", "/dast/pentest/applications/01KXH83DVSSCRA1PF9NER6H813/estimate", `{"estimate":{"basedOnHistoricalRuns":0,"confidence":"low","durationSeconds":150,"inputTokens":120000,"llmCostUsdCents":4,"outputTokens":9000,"source":"heuristic"}}`),
				ok("GET", "/dast/pentest/applications/01KXH83DVSSCRA1PF9NER6H813/preflight/latest", `{}`),
			},
			want: "Pentest estimate for 01KXH83DVSSCRA1PF9NER6H813: about 2 minutes (low confidence, from heuristic, 0 earlier runs).\n" +
				"No readiness check has run for this application.\n" +
				"To request a pentest, use the Pentests page of the Nullify dashboard.",
		},
		{
			name:   "readiness of an application that does not exist",
			run:    func(s *Service) (Result, error) { return s.Pentest(context.Background(), "nope") },
			routes: []route{{method: "GET", path: "/dast/pentest/applications/nope", status: 404, body: `{"status":"NOT_FOUND","error":"not found: DATABASE_ITEM_NOT_FOUND: item not found"}`}},
			want:   "No pentest application has the ID nope. Run /pentest to see the recent pentests and their applications.",
		},
		{
			name: "exposure of a code finding",
			run:  func(s *Service) (Result, error) { return s.Exposure(context.Background(), sessionKeyID) },
			routes: []route{ok("POST", "/admin/findings",
				`{"findings":[{"id":"01M8WXGS82B2EJ1585M6DY9Y76","type":"Code","repository":"go-webapp-sample","aiTitle":"Hardcoded session key lets anyone forge an admin cookie and take over the API","isInternetReachable":false}],"total":1}`)},
			want: `"Hardcoded session key lets anyone forge an admin cookie and take over the API" (01M8WXGS82B2EJ1585M6DY9Y76) is a Code finding. ` +
				"Cloud exposure from the asset graph is available only for cloud findings, because they name a cloud resource. Triage recorded that it is not reachable from the internet. Run /triage 01M8WXGS82B2EJ1585M6DY9Y76 for the details.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: tt.routes}

			got, err := tt.run(f.service(tt.repo, ""))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got.Text)
		})
	}
}

const memoryJSON = `{"confidence":0.9,"content":"Q: How is data classified for repository #49? I need this to triage its findings correctly.\nA: Repository #49 is an internal admin console, accessible via VPN only. Data classification: internal-only. No customer data is stored or processed in this repository.","createdAt":"2026-07-09T19:01:17.122448Z","createdBy":"context_action_item","id":"ctxclar:4f6a5a77227eb86b1f93211e13ce8bfb","isUserCreated":true,"memoryType":"KNOWLEDGE","priority":"INFO","status":"active","version":1}`

func TestIntegrations(t *testing.T) {
	connector := func(name, category, status string) string {
		return fmt.Sprintf(`{"providerId":%q,"capability":"x","category":%q,"displayName":%q,"status":%q}`, name, category, name, status)
	}
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "connected and not connected", body: fixture(t, "integrations.json"),
			want: "Connected: AWS (cloud), Google Cloud (cloud)\nNot connected: Jira (ticketing), Linear (ticketing), Slack (notifications)"},
		{name: "connections that need attention, fail, wait or were disconnected",
			body: `{"connectors":[` + connector("Jira", "ticketing", "needs_attention") + "," + connector("Slack", "notifications", "error") + "," +
				connector("Linear", "ticketing", "pending") + "," + connector("AWS", "cloud", "disconnected") + "," +
				connector("Okta", "identity", "paused") + `]}`,
			want: "Connected: none\nNeeds attention: Jira (ticketing)\nFailing: Slack (notifications)\nBeing connected: Linear (ticketing)\n" +
				"Disconnected: AWS (cloud)\nNot connected: none\nOther status: Okta (identity, paused)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: []route{ok("GET", "/admin/integrations/catalog", tt.body)}}

			v, err := Integrations(context.Background(), f.client())

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, v.Text)
			require.NotContains(t, string(v.Data), "externalId")
		})
	}
}

func TestStatusLine(t *testing.T) {
	count := func(label string, total int) route {
		return route{method: "POST", path: "/admin/findings", contains: label, status: 200, body: fmt.Sprintf(`{"findings":[],"total":%d}`, total)}
	}
	tests := []struct {
		name      string
		repo      string
		routes    []route
		want      string
		wantCalls int
	}{
		{
			name:      "open urgent and important findings",
			repo:      "acme/go-webapp-sample",
			routes:    []route{count("URGENT", 2), count("IMPORTANT", 5)},
			want:      "go-webapp-sample: 2 urgent, 5 important open",
			wantCalls: 2,
		},
		{
			name:      "repository that is not monitored",
			repo:      "acme/orders-api",
			routes:    []route{count("URGENT", 0), count("IMPORTANT", 0), ok("GET", "/admin/repositories", fixture(t, "repositories.json"))},
			want:      "orders-api: not monitored",
			wantCalls: 3,
		},
		{
			name: "no git remote",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: tt.routes}

			got, err := f.service(tt.repo, "").StatusLine(context.Background())

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
			require.Len(t, f.calls, tt.wantCalls)
			for i, call := range f.calls {
				if call == "POST /admin/findings" {
					require.Contains(t, f.bodies[i], `"isPushWorkflow":true`)
					require.NotContains(t, f.bodies[i], `"isDefaultBranch"`)
				}
			}
		})
	}
}

func TestReadPostureExcludesPRBranches(t *testing.T) {
	count := func(contains string, total int) route {
		return route{method: "POST", path: "/admin/findings", contains: contains, status: 200, body: fmt.Sprintf(`{"findings":[],"total":%d}`, total)}
	}
	f := &fakeAPI{routes: []route{
		count(`"URGENT"`, 2),
		count(`"IMPORTANT"`, 5),
		count(`"pastSla":true`, 1),
		ok("POST", "/admin/findings", `{"findings":[],"total":12}`),
	}}

	got, err := ReadPosture(context.Background(), f.client(), "")

	require.NoError(t, err)
	require.Equal(t, Posture{Monitored: true, Open: 12, Urgent: 2, Important: 5, PastSLA: 1}, got)
	require.Len(t, f.bodies, 4)
	for _, body := range f.bodies {
		require.Contains(t, body, `"isPushWorkflow":true`)
		require.NotContains(t, body, `"isDefaultBranch"`)
	}
}

func TestUsage(t *testing.T) {
	f := &fakeAPI{routes: []route{ok("GET", "/admin/metrics/usage/ledger", fixture(t, "ledger.json"))}}
	since := time.Date(2026, 12, 10, 9, 0, 0, 0, time.Local)

	got, err := f.service("", "").Usage(context.Background(), "chat-1", since)

	require.NoError(t, err)
	require.Equal(t, "Nullify chat usage since 10 Dec 09:00: 3 runs for your whole organisation. The usage ledger does not record which chat a run belongs to, so this is not the usage of this chat alone.", got)
	require.NotContains(t, got, "$")
}

func TestDoctor(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".cursor"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"nullify":{"command":"nullify","args":["mcp","serve"]}}}`), 0o600))
	expiry := time.Now().Add(-time.Hour).Unix()
	expired := "e30." + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, expiry)) + ".sig"
	f := &fakeAPI{routes: []route{ok("GET", "/admin/repositories", fixture(t, "repositories.json"))}}

	got := Doctor(context.Background(), DoctorDeps{
		Token:           func(context.Context) (string, error) { return expired, nil },
		Capabilities:    func(context.Context) (chat.General, error) { return chat.General{ChatID: "c1", ReviewMode: true}, nil },
		Client:          func(context.Context) (*api.Client, error) { return f.client(), nil },
		Repo:            func() string { return "acme/go-webapp-sample" },
		PackageFirewall: func(context.Context) error { return errors.New("dial tcp: lookup firewall: no such host") },
		LookPath:        func(string) (string, error) { return "/usr/local/bin/nullify", nil },
		Home:            home,
	})

	require.Equal(t, []DoctorCheck{
		{Name: "Sign-in", Detail: fmt.Sprintf("The token expired at %s. Run nullify auth login.", time.Unix(expiry, 0).Local().Format(time.DateTime))},
		{Name: "API host", Detail: "Not checked: this build of the CLI cannot run this check."},
		{Name: "Server features", OK: true, Detail: "Local tools off, review mode on, new chats off. Without local tools the chat cannot read the files on this computer."},
		{Name: "MCP", OK: true, Detail: "nullify mcp serve can start from /usr/local/bin/nullify. Used by: Cursor."},
		{Name: "Hooks", Detail: "Not checked: this build of the CLI cannot run this check."},
		{Name: "Developer firewall (packages)", Detail: "Cannot reach the Developer firewall package service: dial tcp: lookup firewall: no such host. Check your network and proxy."},
		{Name: "Repository", OK: true, Detail: "acme/go-webapp-sample is monitored."},
	}, got)
}

func TestListCampaigns(t *testing.T) {
	campaigns := func(n int) string {
		var items []string
		for i := range n {
			items = append(items, fmt.Sprintf(`{"id":"01KCAMPAIGN%02d","status":"active","title":"Fix lodash %d","endDate":"2026-12-31T00:00:00Z"}`, i, i))
		}
		return fmt.Sprintf(`{"campaigns":[%s],"numItems":%d,"version":"v1"}`, strings.Join(items, ","), n)
	}
	row := func(i int) string {
		return fmt.Sprintf("01KCAMPAIGN%02d  active     Fix lodash %d  ends 2026-12-31\n", i, i)
	}
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "campaigns that fit", body: campaigns(2),
			want: "2 campaigns:\n" + row(0) + row(1) + "nullify campaigns get <id> shows one campaign."},
		{name: "more campaigns than the list shows", body: campaigns(11),
			want: "10 campaigns:\n" + row(0) + row(1) + row(2) + row(3) + row(4) + row(5) + row(6) + row(7) + row(8) + row(9) +
				"More campaigns: /campaigns --page 2 --limit 10 or nullify campaigns list --all.\nnullify campaigns get <id> shows one campaign."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: []route{ok("GET", "/manager/campaigns", tt.body)}}

			v, err := ListCampaigns(context.Background(), f.client())

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, v.Text)
		})
	}
}

func TestDoctorPackageFirewall(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want DoctorCheck
	}{
		{name: "a decision", want: DoctorCheck{Name: "Developer firewall (packages)", OK: true, Detail: "The Developer firewall package service responded."}},
		{name: "no package policy", err: pkgpolicy.ErrNoPolicy, want: DoctorCheck{Name: "Developer firewall (packages)",
			Detail: "Package firewall is disabled for this workspace. Ask your Nullify administrator to check the package firewall entitlement."}},
		{name: "no package firewall route", err: pkgpolicy.ErrNoFirewall, want: DoctorCheck{Name: "Developer firewall (packages)",
			Detail: "The package firewall endpoint is unavailable on this server. Check the Nullify host and ask your administrator to verify the server version."}},
		{name: "access refused", err: fmt.Errorf("%w: Nullify %w (HTTP 403)", pkgpolicy.ErrFirewall, pkgpolicy.ErrAccessRefused),
			want: DoctorCheck{Name: "Developer firewall (packages)", Detail: "Access to package checks was denied. Run 'nullify auth login' for the correct workspace and ask your administrator to verify your permissions."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkPackageFirewall(context.Background(), DoctorDeps{PackageFirewall: func(context.Context) error { return tt.err }})

			require.Equal(t, tt.want, got)
		})
	}
}
