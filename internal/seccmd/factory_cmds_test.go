package seccmd

import (
	"context"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFactorySlashCommandsRegistered(t *testing.T) {
	svc := (&fakeAPI{}).service("acme/api", "")
	names := make(map[string]bool)
	for _, cmd := range svc.Commands() {
		names[cmd.Name] = true
	}
	for _, want := range []string{
		"owners", "logs", "traces", "docs", "blast-radius",
		"rules", "remember", "recipe", "budget", "firewall", "overrides",
	} {
		require.True(t, names[want], "missing command /%s", want)
	}
}

func TestOwnersCommand(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/repositories", `{"repositories":[{"owner":"acme","repository":"api","repositoryId":"repo-9","isEnrolled":true}]}`),
		ok("GET", "/admin/code-ownership", `{"team":"Platform","lead":"alice","owners":["@acme/platform"],"slackChannel":"#platform-eng","ticketProject":"PLAT","reviewers":["bob","carol"]}`),
	}}
	svc := f.service("acme/api", "")

	res, err := svc.Owners(context.Background(), "pkg/auth/token.go")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Platform")
	require.Contains(t, res.Text, "#platform-eng")
	require.Contains(t, res.Text, "@acme/platform")
	require.Contains(t, res.Text, "PLAT")
	require.Contains(t, res.Text, "bob, carol")
	require.Contains(t, res.Text, "pkg/auth/token.go")

	res, err = svc.Owners(context.Background(), "acme/api")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Ownership for acme/api")

	_, err = svc.Owners(context.Background(), "a b c")
	require.ErrorIs(t, err, ErrUsage)
}

func TestLogsAndTracesCommands(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/observability/sources", `{"sources":[{"connectionId":"conn-logs","provider":"loki","signals":["logs"]},{"connectionId":"conn-1","provider":"datadog","signals":["traces"]}]}`),
		ok("POST", "/admin/integrations/connections/conn-logs/observability/search", `{"limited":false,"rows":[{"timestamp":"2026-12-19T00:00:00Z","service":"checkout","traceId":"0123456789abcdef","durationMs":412,"excerpt":"timeout calling stripe"}]}`),
		ok("POST", "/admin/integrations/connections/conn-1/observability/search", `{"limited":false,"rows":[{"timestamp":"2026-12-19T00:00:00Z","service":"checkout","traceId":"0123456789abcdef0123456789abcdef","durationMs":412,"excerpt":"timeout calling stripe"},{"traceId":"0123456789abcdef0123456789abcdef","excerpt":"second span"}]}`),
	}}
	svc := f.service("acme/api", "")

	res, err := svc.Logs(context.Background(), "--since 30m service:checkout level:error")
	require.NoError(t, err)
	require.Contains(t, res.Text, "timeout calling stripe")
	require.Contains(t, res.Text, "412ms")
	require.Contains(t, f.bodies[1], `"signal":"logs"`)
	require.NotContains(t, f.bodies[1], `"traceId"`)

	res, err = svc.Traces(context.Background(), "0123456789abcdef0123456789abcdef")
	require.NoError(t, err)
	require.Contains(t, res.Text, "trace=0123456789abcdef")
	require.Contains(t, res.Text, `Trace "0123456789abcdef0123456789abcdef" (connection conn-1, rows: 2)`)
	require.Contains(t, res.Text, "second span")
	require.Equal(t, "POST /admin/integrations/connections/conn-1/observability/search", f.calls[len(f.calls)-1])
	require.Contains(t, f.bodies[len(f.bodies)-1], `"signal":"trace"`)
	require.Contains(t, f.bodies[len(f.bodies)-1], `"traceId":"0123456789abcdef0123456789abcdef"`)
	require.Contains(t, f.bodies[len(f.bodies)-1], `"query":""`)
	require.NotContains(t, f.bodies[len(f.bodies)-1], `trace_id=`)

	res, err = svc.Traces(context.Background(), "service.name=checkout")
	require.NoError(t, err)
	require.Contains(t, res.Text, "trace=0123456789abcdef")
	require.Contains(t, f.bodies[len(f.bodies)-1], `"signal":"traces"`)
	require.Contains(t, f.bodies[len(f.bodies)-1], `"query":"service.name=checkout"`)
	require.NotContains(t, f.bodies[len(f.bodies)-1], `"traceId"`)

	_, err = svc.Logs(context.Background(), "")
	require.ErrorIs(t, err, ErrUsage)
}

func TestDocsCommand(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/context/vault/files", `{"files":[{"documentId":"doc-1","fileName":"incident-runbook.md"}]}`),
		ok("POST", "/context/vault/search", `{"results":[{"documentId":"doc-1","fileName":"incident-runbook.md","text":"Page on-call SRE immediately"}]}`),
		ok("GET", "/context/vault/document/doc-1/text", `{"documentId":"doc-1","fileName":"incident-runbook.md","text":"Step 1: check dashboards","truncated":false}`),
	}}
	svc := f.service("acme/api", "")

	res, err := svc.Docs(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "incident-runbook.md")

	res, err = svc.Docs(context.Background(), "on-call")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Page on-call SRE immediately")

	res, err = svc.Docs(context.Background(), "read doc-1")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Step 1: check dashboards")

	_, err = svc.Docs(context.Background(), "read")
	require.ErrorIs(t, err, ErrUsage)
}

func TestBlastRadiusCommand(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/context/asset-graph/retrieve", `{"results":[{"nodeId":"node-api","name":"acme/api"}]}`),
		ok("GET", "/context/asset-graph/reachability", `{"isInternetFacing":true,"status":"reachable","path":[{"id":"internet"},{"id":"alb"},{"id":"node-api"}]}`),
		ok("GET", "/context/asset-graph/attack-paths", `{"attackPaths":[{"id":"ap-1","entryNodeId":"internet","entryNodeKind":"internet","terminalNodeId":"prod-db","terminalNodeKind":"database","pathNodeIds":["internet","alb","node-api","prod-db"],"maxFindingSeverity":"critical"}]}`),
	}}
	svc := f.service("acme/api", "")

	res, err := svc.BlastRadius(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "INTERNET-FACING")
	require.Contains(t, res.Text, "3 ingress hops")
	require.Contains(t, res.Text, "internet -> alb -> node-api -> prod-db")
	require.Contains(t, res.Text, "[CRITICAL]")
}

func TestRulesAndRememberCommands(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/context/organization", `{"summary":"B2B payments platform"}`),
		ok("POST", "/context/memories/search", `{"results":[{"memory":{"id":"m1","title":"Migrations","content":"Always write reversible Down migrations"}}]}`),
		ok("POST", "/context/memories", `{"memory":{"id":"m99"}}`),
	}}
	svc := f.service("acme/api", "")

	res, err := svc.Rules(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Always write reversible Down migrations")

	res, err = svc.Remember(context.Background(), "--class procedural Always run go test -race before merge")
	require.NoError(t, err)
	require.NotNil(t, res.Proposal)
	require.Contains(t, res.Proposal.Summary, "procedural")

	applied, err := res.Proposal.Apply(context.Background())
	require.NoError(t, err)
	require.Contains(t, applied, "m99")
	require.Contains(t, f.bodies[len(f.bodies)-1], `"repo:acme/api"`)

	_, err = svc.Remember(context.Background(), "")
	require.ErrorIs(t, err, ErrUsage)
}

func TestRecipeBudgetAndFirewallCommands(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/repositories", `{"repositories":[{"owner":"acme","repository":"api","repositoryId":"repo-9","isEnrolled":true}]}`),
		ok("GET", "/context/repositories/repo-9/execution-recipes", `{"recipes":[{"name":"backend","verified":true,"buildCommand":"go build ./...","testCommand":"go test -race ./...","runCommand":"go run ./cmd/api"}]}`),
		ok("GET", "/admin/ai-limits/me", `{"userId":"u1","personalUsage":{"measured":true},"dailySpentMicrocredits":25000000,"dailyLimitMicrocredits":50000000,"monthlySpentMicrocredits":120000000,"monthlyLimitMicrocredits":200000000,"softWarningActive":true,"enforcementMode":"warn","allowedModels":["claude-sonnet-4-6"],"bySource":[{"source":"cli_chat","dailyMicrocredits":15000000,"monthlyMicrocredits":80000000},{"source":"ai_gateway","dailyMicrocredits":10000000,"monthlyMicrocredits":40000000}]}`),
		ok("GET", "/admin/git-firewall/policy", `{"revision":4,"vulnMinSeverity":"high","rules":{"secrets":"block","protectedRefs":"block_with_override"}}`),
		ok("GET", "/admin/git-firewall/events", `{"events":[{"rule":"protectedRefs","repository":"acme/api","reason":"hotfix release"}]}`),
		ok("GET", "/pkgfirewall/policy", `{"policy":{"enforcementTier":"block_with_override","vulnBlockSeverity":"critical","ecosystems":{"npm":{"enabled":true},"pypi":{"enabled":true,"enforcementTier":"hard_block"},"go":{"enabled":true}}}}`),
		ok("GET", "/pkgfirewall/overrides", `{"overrides":[{"ecosystem":"npm","name":"left-pad","reason":"legacy build","userId":"bob"}]}`),
	}}
	svc := f.service("acme/api", "")

	res, err := svc.Recipe(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "go test -race ./...")
	require.Contains(t, res.Text, "verified")

	res, err = svc.Budget(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "25 credits / 50 credits")
	require.Contains(t, res.Text, "50%")
	require.Contains(t, res.Text, "SOFT WARNING")
	require.Contains(t, res.Text, "cli_chat")
	require.Contains(t, res.Text, "ai_gateway")

	res, err = svc.Firewall(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, res.Text, "Revision: 4")
	require.Contains(t, res.Text, "secrets=block")
	require.Contains(t, res.Text, "block_with_override")
	require.Contains(t, res.Text, "hotfix release")
	require.Contains(t, res.Text, "npm/left-pad")
}

func TestOverridesCommand(t *testing.T) {
	t.Run("combined git and packages audit table sorted newest first", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/admin/git-firewall/events", `{"events":[{"rules":["protectedRefs"],"repository":"acme/api","overrideReason":"hotfix release","actor":"alice","timestamp":"2026-12-19T02:00:00Z"}]}`),
			ok("GET", "/pkgfirewall/overrides", `{"overrides":[{"ecosystem":"npm","name":"left-pad","version":"1.3.0","rule":"vuln","reason":"legacy build","userId":"bob","createdAt":"2026-12-19T03:30:00Z"}]}`),
		}}
		svc := f.service("acme/api", "")

		res, err := svc.Overrides(context.Background(), "")
		require.NoError(t, err)
		require.Contains(t, res.Text, "Developer firewall overrides (2):")
		require.Contains(t, res.Text, "SOURCE")
		require.Contains(t, res.Text, "ACTOR")
		require.Contains(t, res.Text, "npm/left-pad@1.3.0")
		require.Contains(t, res.Text, "acme/api")
		require.Contains(t, res.Text, "protectedRefs")
		require.Contains(t, res.Text, "hotfix release")
		require.Contains(t, res.Text, "legacy build")
		require.Contains(t, res.Text, "alice")
		require.Contains(t, res.Text, "bob")
		// Newer package override should appear before older git override.
		require.Less(t,
			indexOfString(res.Text, "npm/left-pad@1.3.0"),
			indexOfString(res.Text, "acme/api"),
		)
	})

	t.Run("filter git only", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/admin/git-firewall/events", `{"events":[{"rule":"secrets","repository":"acme/web","reason":"test fixture","actor":"carol","createdAt":"2026-12-19T01:00:00Z"}]}`),
		}}
		svc := f.service("acme/web", "")

		res, err := svc.Overrides(context.Background(), "git")
		require.NoError(t, err)
		require.Contains(t, res.Text, "acme/web")
		require.Contains(t, res.Text, "test fixture")
		require.NotContains(t, res.Text, "pkg")
	})

	t.Run("filter packages only", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/pkgfirewall/overrides", `{"overrides":[{"ecosystem":"pypi","name":"requests","reason":"pinned mirror","userId":"dave"}]}`),
		}}
		svc := f.service("acme/api", "")

		res, err := svc.Overrides(context.Background(), "packages")
		require.NoError(t, err)
		require.Contains(t, res.Text, "pypi/requests")
		require.Contains(t, res.Text, "pinned mirror")
	})

	t.Run("invalid usage returns ErrUsage", func(t *testing.T) {
		svc := (&fakeAPI{}).service("acme/api", "")
		_, err := svc.Overrides(context.Background(), "invalid")
		require.ErrorIs(t, err, ErrUsage)

		_, err = svc.Overrides(context.Background(), "git packages")
		require.ErrorIs(t, err, ErrUsage)
	})
}

func indexOfString(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func TestFactoryContractsAndSecurityFixes(t *testing.T) {
	t.Run("owners decodes structured CodeOwnerEntry", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/admin/repositories", `{"repositories":[{"owner":"acme","repository":"api","repositoryId":"repo-9","isEnrolled":true}]}`),
			ok("GET", "/admin/code-ownership", `{"team":"Core","lead":{"name":"Alice","email":"alice@acme.io"},"owners":[{"name":"Bob","username":"bob"}],"reviewers":[{"username":"carol"}],"slackChannel":"#core"}`),
		}}
		svc := f.service("acme/api", "")
		res, err := svc.Owners(context.Background(), "")
		require.NoError(t, err)
		require.Contains(t, res.Text, "Lead:           Alice")
		require.Contains(t, res.Text, "Bob (@bob)")
		require.Contains(t, res.Text, "@carol")
	})

	t.Run("firewall decodes nested policy and override fields", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/admin/git-firewall/policy", `{"policy":{"revision":7,"vulnMinSeverity":"critical","rules":{"secrets":"block"}}}`),
			ok("GET", "/admin/git-firewall/events", `{"events":[{"rule":"protectedRefs","repository":"acme/api","overrideReason":"emergency fix","userEmail":"oncall@acme.io"}]}`),
			ok("GET", "/pkgfirewall/policy", `{"policy":{"enforcementTier":"hard_block","vulnBlockSeverity":"high","ecosystems":{"go":{"enabled":true},"npm":{"enabled":true}}}}`),
			ok("GET", "/pkgfirewall/overrides", `{"overrides":[{"ecosystem":"go","name":"example.com/mod","reason":"approved exception","userId":"sec@acme.io"}]}`),
		}}
		svc := f.service("acme/api", "")
		res, err := svc.Firewall(context.Background(), "")
		require.NoError(t, err)
		require.Contains(t, res.Text, "Revision: 7")
		require.Contains(t, res.Text, "emergency fix")
		require.Contains(t, res.Text, "go/example.com/mod")

		ov, err := svc.Overrides(context.Background(), "")
		require.NoError(t, err)
		require.Contains(t, ov.Text, "oncall@acme.io")
		require.Contains(t, ov.Text, "sec@acme.io")
		require.Contains(t, ov.Text, "go/example.com/mod")
	})

	t.Run("recipe falls back to per-project resolution", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/admin/repositories", `{"repositories":[{"owner":"acme","repository":"api","repositoryId":"repo-9","isEnrolled":true}]}`),
			ok("GET", "/context/repositories/repo-9", `{"repository":{"id":"repo-9","name":"acme/api","projects":[{"id":"p-1","name":"service"}]}}`),
			ok("GET", "/context/repositories/repo-9/projects/p-1/execution-recipe", `{"resolution":{"status":"resolved","trust":"verified","recipe":{"steps":[{"phase":"setup","command":"go mod tidy"},{"phase":"test","command":"go test ./..."}]}}}`),
		}}
		svc := f.service("acme/api", "")
		res, err := svc.Recipe(context.Background(), "")
		require.NoError(t, err)
		require.Contains(t, res.Text, "service")
		require.Contains(t, res.Text, "go test ./...")
	})

	t.Run("rules merges ground rules and remember supports team scope", func(t *testing.T) {
		f := &fakeAPI{routes: []route{
			ok("GET", "/context/repositories", `{"repositories":[{"id":"42","name":"acme/api"}]}`),
			ok("GET", "/context/organization", `{"summary":"Fintech"}`),
			ok("GET", "/manager/groundrules", `{"groundRules":{"disablePrCreation":true,"disableTicketClosure":true}}`),
			ok("POST", "/context/memories/search", `{"results":[{"memory":{"id":"m1","content":"Run lint"}}]}`),
			ok("POST", "/context/memories", `{"memory":{"id":"m2"}}`),
		}}
		svc := f.service("acme/api", "")

		res, err := svc.Rules(context.Background(), "")
		require.NoError(t, err)
		require.Contains(t, res.Text, "Automated PR creation is disabled")
		require.Contains(t, res.Text, "Automated ticket closure is disabled")

		rem, err := svc.Remember(context.Background(), "--scope team Deploy on Fridays only with approval")
		require.NoError(t, err)
		require.NotNil(t, rem.Proposal)
		_, err = rem.Proposal.Apply(context.Background())
		require.NoError(t, err)
		require.Contains(t, f.bodies[len(f.bodies)-1], `"scope":"TEAM"`)

		remRepo, err := svc.Remember(context.Background(), "Always run sqlc generate")
		require.NoError(t, err)
		require.NotNil(t, remRepo.Proposal)
		_, err = remRepo.Proposal.Apply(context.Background())
		require.NoError(t, err)
		require.Contains(t, f.bodies[len(f.bodies)-1], `"repo:42"`)
	})

	t.Run("validSnapshotURL blocks loopback and metadata endpoints", func(t *testing.T) {
		parse := func(raw string) *url.URL {
			u, err := url.Parse(raw)
			require.NoError(t, err)
			return u
		}
		require.True(t, validSnapshotURL(parse("https://s3.amazonaws.com/bucket/snap.tar.gz?X-Amz-Signature=abc"), false))
		require.True(t, validSnapshotURL(parse("https://minio.corp.example/bucket/snap.tar.gz"), true))
		require.False(t, validSnapshotURL(parse("https://127.0.0.1/secret"), true))
		require.False(t, validSnapshotURL(parse("https://169.254.169.254/latest/meta-data/"), true))
		require.False(t, validSnapshotURL(parse("https://[::1]/secret"), true))
		require.False(t, validSnapshotURL(parse("https://localhost/secret"), true))
		require.False(t, validSnapshotURL(parse("http://example.com/snap.tar.gz"), true))
	})
}

func TestBudgetAmountUnits(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "cents only", body: `{"dailySpentCents":400,"dailyLimitCents":5000,"monthlySpentCents":900,"bySource":[{"source":"cli_chat","dailyCents":400,"monthlyCents":900}]}`,
			want: "Personal AI Budget\n  Daily:   [##------------------]   8%  $4.00 / $50.00\n  Monthly: [--------------------]   n/a  $9.00 / unlimited\n  Status:  OK\n  By source:\n    cli_chat        daily $4.00 · monthly $9.00"},
		{name: "no credit prices", body: `{"creditPricingAvailable":false,"dailySpentCents":400,"dailySpentMicrocredits":0,"monthlySpentCents":900,"hardBlocked":true}`,
			want: "Personal AI Budget\n  Daily:   unavailable\n  Monthly: unavailable\n  Status:  BLOCKED"},
		{name: "not measured", body: `{"dailySpentCents":0,"personalUsage":{"measured":false}}`,
			want: "This installation does not measure AI use per person. See Settings > Budgets in the web app."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{routes: []route{ok("GET", "/admin/ai-limits/me", tt.body)}}

			got, err := f.service("acme/api", "").Budget(t.Context(), "")

			require.NoError(t, err)
			require.Equal(t, tt.want, got.Text)
		})
	}
}
