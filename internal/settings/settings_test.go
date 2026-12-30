package settings

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type fakeAPI struct {
	document string
	status   int
	sent     []string
}

func (f *fakeAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := http.StatusOK, f.document
	if r.Method != http.MethodGet {
		var content []byte
		if r.Body != nil {
			var err error
			if content, err = io.ReadAll(r.Body); err != nil {
				return nil, err
			}
		}
		f.sent = append(f.sent, r.Method+" "+r.URL.Path+" "+string(content))
		status, body = f.status, `{}`
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (f *fakeAPI) client() *api.Client {
	return api.NewClient("acme.nullify.ai", "tok", nil, api.WithHTTPClient(&http.Client{Transport: f}))
}

const (
	managerDocument      = `{"settings":{"groundRules":"Ask first","automatedThreatInvestigations":false,"chatRetentionDays":0,"blockedActionTypes":[],"primaryContactUserId":"u1","updatedAt":"2026-11-09T02:26:41.924237Z"}}`
	programDocument      = `{"program":{"id":"p1","autonomy":"explicit","announceWindowDays":3,"minCoveragePerGoal":1,"maxConcurrentCampaigns":4,"defaultCampaignDays":30,"reviewCadenceDays":7,"capacityPerWeek":25,"updatedAt":"2026-11-09T03:37:08Z"}}`
	prDocument           = `{"allowRequestChangesReviews":true,"cvssEnforcement":false,"findingsPolicy":"none","enabled":false,"minPriority":"IMPORTANT","minSeverity":"ANY","mode":"never_block","prReviewsEnabled":false,"prScansEnabled":true,"pushScansEnabled":false,"mergeApprovedFixPullRequests":false,"mergeUnreviewedCodeFixPullRequests":false,"mergeUnreviewedDependencyFixPullRequests":false,"scaBlockCvssThreshold":7,"dependencyExclusions":[{"ecosystem":"npm","package":"left-pad"}]}`
	prDocumentAutoMerge  = `{"allowRequestChangesReviews":true,"cvssEnforcement":false,"findingsPolicy":"none","enabled":false,"minPriority":"IMPORTANT","minSeverity":"ANY","mode":"never_block","prReviewsEnabled":false,"prScansEnabled":true,"pushScansEnabled":false,"fixPullRequestAutoMergeMode":"off","mergeApprovedFixPullRequests":false,"mergeUnreviewedCodeFixPullRequests":false,"mergeUnreviewedDependencyFixPullRequests":false,"scaBlockCvssThreshold":7}`
	writesDocument       = `{"externalWrites":{"pullRequests":{"enabled":true,"locked":false},"pullRequestReviews":{"enabled":true,"locked":false},"gitWrites":{"enabled":true,"locked":false},"tickets":{"enabled":false,"locked":true,"lockReason":"No ticket tool is connected"},"messaging":{"enabled":true,"locked":false}}}`
	featuresDocument     = `{"capabilities":[{"capability":"scheduled_cloud_scans","title":"Cloud scans","description":"Runs them.","enabled":true,"locked":false},{"capability":"scheduled_dependency_scans","title":"Dependency scans","description":"Runs them.","enabled":true,"locked":false,"customerUpdatedAt":"2026-11-23T09:22:58.620403Z"}]}`
	slaDocument          = `{"slas":[{"id":"s1","priority":"URGENT","severity":"CRITICAL","maxDaysToFix":7,"allowExtensions":true}]}`
	bughuntDocument      = `{"config":{"id":"b1","tenantId":"t1","enabled":false,"cadence":"daily","intensity":"low","scope":{"include":[],"exclude":[]},"suites":[{"suite":"port_scan"}],"credentials":[],"vulnClasses":[],"rulesOfEngagement":{"testingAllowed":true,"eligibleForBounty":false},"scopeVersion":3,"roeAcknowledgedAt":"2026-11-01T00:00:00Z","updatedAt":"2026-11-01T00:00:00Z"},"ownershipVerification":{"status":"verified"}}`
	usageDocument        = `{"defaults":{"enabled":false,"enforcementMode":"soft_warn","softWarningPct":80,"allowedModels":[],"dailyLimitMicrocredits":50000000}}`
	destinationsDocument = `{"destinations":{"nullifySharedSlack":{"enabled":true},"tenantSlack":{"available":true,"enabled":true,"channelId":"C1"},"microsoftTeams":{"enabled":true,"webhookHost":"example.com"}}}`
	alertsDocument       = `{"centralSecurityChannel":{"id":"Slack","slack":{"id":"C1","thread_ts":""}},"rulesFingerprint":"f1","notifications":[{"events":{"all":{"minimumPriority":2}},"targets":{"slack":{"channels":["C1"]}}}]}`
	pushDocument         = `{"rulesFingerprint":"f1","notifications":[{"targets":{"push":{"channelId":"p1"}}}]}`
	rulesDocument        = `{"groundRules":{"id":"g1","createdAt":"2026-10-17T03:31:51.337731Z","updatedAt":"2026-10-17T03:31:51.337731Z","disablePRCreation":true,"disablePRComments":false,"disablePRClosure":false,"disableTicketCreation":false,"disableTicketComments":false,"disableTicketClosure":false,"disableChannelMessages":false,"disableDirectMessages":false,"disableReviewerCandidateSelection":false}}`
)

func TestSectionsSaveOnlyWhatWasNamed(t *testing.T) {
	tests := []struct {
		name     string
		section  string
		document string
		set      []Assignment
		want     []string
	}{
		{name: "manager sends the change and the revision", section: "manager", document: managerDocument,
			set:  []Assignment{{Key: "automatedThreatInvestigations", Value: "true"}},
			want: []string{`PUT /admin/manager/settings {"automatedThreatInvestigations":true,"expectedUpdatedAt":"2026-11-09T02:26:41.924237Z"}`}},
		{name: "ways of working keep their line breaks", section: "manager", document: managerDocument,
			set:  []Assignment{{Key: "ground-rules", Value: "One\nTwo, three"}},
			want: []string{`PUT /admin/manager/settings {"expectedUpdatedAt":"2026-11-09T02:26:41.924237Z","groundRules":"One\nTwo, three"}`}},
		{name: "a program keeps its capacity", section: "program", document: programDocument,
			set:  []Assignment{{Key: "maxConcurrentCampaigns", Value: "6"}},
			want: []string{`PATCH /manager/program {"announceWindowDays":3,"autonomy":"explicit","capacityPerWeek":25,"defaultCampaignDays":30,"maxConcurrentCampaigns":6,"minCoveragePerGoal":1,"reviewCadenceDays":7}`}},
		{name: "ground rules keep the other rules", section: "ground-rules", document: rulesDocument,
			set:  []Assignment{{Key: "disableTicketClosure", Value: "on"}},
			want: []string{`POST /manager/groundrules {"expectedUpdatedAt":"2026-10-17T03:31:51.337731Z","groundRules":{"createdAt":"2026-10-17T03:31:51.337731Z","disableChannelMessages":false,"disableDirectMessages":false,"disablePRClosure":false,"disablePRComments":false,"disablePRCreation":true,"disableReviewerCandidateSelection":false,"disableTicketClosure":true,"disableTicketComments":false,"disableTicketCreation":false,"id":"g1","updatedAt":"2026-10-17T03:31:51.337731Z"}}`}},
		{name: "actions keep the initialized mark", section: "actions", document: `{"config":{"id":"c1","enableActions":false,"initialized":true}}`,
			set:  []Assignment{{Key: "enableActions", Value: "true"}},
			want: []string{`POST /manager/config {"config":{"enableActions":true,"initialized":true}}`}},
		{name: "escalations keep the channel", section: "escalations", document: `{"escalation":{"mode":"channel","channelId":"C1","channelName":"security"}}`,
			set:  []Assignment{{Key: "mode", Value: "both"}},
			want: []string{`PUT /manager/escalations/config {"escalation":{"channelId":"C1","channelName":"security","mode":"both"}}`}},
		{name: "a pull request switch keeps the gate", section: "pull-requests", document: prDocument,
			set:  []Assignment{{Key: "prReviewsEnabled", Value: "true"}, {Key: "pushScansEnabled", Value: "true"}},
			want: []string{`PUT /admin/pr-gate-settings {"allowRequestChangesReviews":true,"cvssEnforcement":false,"enabled":false,"expectedMergeApprovedFixPullRequests":false,"expectedMergeUnreviewedCodeFixPullRequests":false,"expectedMergeUnreviewedDependencyFixPullRequests":false,"expectedPrScansEnabled":true,"expectedPushScansEnabled":false,"findingsPolicy":"none","minPriority":"IMPORTANT","prReviewsEnabled":true,"pushScansEnabled":true}`}},
		{name: "a blocking policy turns the gate on", section: "pull-requests", document: prDocument,
			set:  []Assignment{{Key: "findingsPolicy", Value: "confirmed"}},
			want: []string{`PUT /admin/pr-gate-settings {"allowRequestChangesReviews":true,"cvssEnforcement":false,"enabled":true,"expectedMergeApprovedFixPullRequests":false,"expectedMergeUnreviewedCodeFixPullRequests":false,"expectedMergeUnreviewedDependencyFixPullRequests":false,"expectedPrScansEnabled":true,"expectedPushScansEnabled":false,"findingsPolicy":"confirmed","minPriority":"IMPORTANT"}`}},
		{name: "fix pull request auto merge mode sends its expected value", section: "pull-requests", document: prDocumentAutoMerge,
			set:  []Assignment{{Key: "fixPullRequestAutoMergeMode", Value: "on_approval"}},
			want: []string{`PUT /admin/pr-gate-settings {"allowRequestChangesReviews":true,"cvssEnforcement":false,"enabled":false,"expectedFixPullRequestAutoMergeMode":"off","expectedMergeApprovedFixPullRequests":false,"expectedMergeUnreviewedCodeFixPullRequests":false,"expectedMergeUnreviewedDependencyFixPullRequests":false,"expectedPrScansEnabled":true,"expectedPushScansEnabled":false,"findingsPolicy":"none","fixPullRequestAutoMergeMode":"on_approval","minPriority":"IMPORTANT"}`}},
		{name: "internal package names keep the cooldown", section: "dependencies", document: `{"cooldownEnabled":true,"cooldownDays":7,"cooldownWarnOnly":false,"acceptedLicenses":["MIT"],"internalNamespaces":["@old"]}`,
			set:  []Assignment{{Key: "internalNamespaces", Value: "@acme, acme-*"}},
			want: []string{`PUT /scpm/settings {"cooldownDays":7,"cooldownEnabled":true,"internalNamespaces":["@acme","acme-*"]}`}},
		{name: "external writes", section: "external-writes", document: writesDocument,
			set:  []Assignment{{Key: "messaging", Value: "off"}},
			want: []string{`PUT /admin/external-writes {"messaging":false}`}},
		{name: "a security channel keeps the alert rules", section: "notifications", document: alertsDocument,
			set:  []Assignment{{Key: "securitySlackChannel", Value: "C2"}},
			want: []string{`PUT /admin/integrations/notifications {"centralSecurityChannel":{"id":"Slack","slack":{"id":"C2","thread_ts":""}},"expectedRulesFingerprint":"f1","notifications":[{"events":{"all":{"minimumPriority":2}},"targets":{"slack":{"channels":["C1"]}}}]}`}},
		{name: "an empty security channel is removed", section: "notifications", document: alertsDocument,
			set:  []Assignment{{Key: "securitySlackChannel", Value: ""}, {Key: "rules", Value: "[]"}},
			want: []string{`PUT /admin/integrations/notifications {"centralSecurityChannel":{"id":""},"expectedRulesFingerprint":"f1","notifications":[]}`}},
		{name: "threat notifications", section: "threat-notifications", document: destinationsDocument,
			set:  []Assignment{{Key: "tenantSlackChannelId", Value: "C2"}, {Key: "nullifySharedSlack", Value: "true"}},
			want: []string{`PUT /admin/integrations/threat-intel/destinations {"tenantSlackChannelId":"C2"}`}},
		{name: "a webhook is always sent", section: "threat-notifications", document: destinationsDocument,
			set:  []Assignment{{Key: "microsoftTeamsWebhookUrl", Value: "https://example.com/hook"}},
			want: []string{`PUT /admin/integrations/threat-intel/destinations {"microsoftTeamsWebhookUrl":"https://example.com/hook"}`}},
		{name: "a security owner keeps the team", section: "security-owner", document: `{"userId":"u1","teamId":"t1","resolvedUserId":"u1","suggestions":[]}`,
			set:  []Assignment{{Key: "userId", Value: "u2"}},
			want: []string{`PUT /admin/config/security-owner {"teamId":"t1","userId":"u2"}`}},
		{name: "routing", section: "routing", document: `{"users":[],"fallback":{}}`,
			set:  []Assignment{{Key: "users", Value: `[{"providerId":"GitHub","login":"octocat"}]`}},
			want: []string{`PUT /admin/config/routing-exclusions {"users":[{"login":"octocat","providerId":"GitHub"}]}`}},
		{name: "each feature has its own request and revision", section: "features", document: featuresDocument,
			set: []Assignment{{Key: "scheduled_cloud_scans", Value: "false"}, {Key: "scheduled-dependency-scans", Value: ""}},
			want: []string{
				`PUT /admin/tenant-capabilities/scheduled_cloud_scans {"enabled":false,"expectedUpdatedAt":null}`,
				`PUT /admin/tenant-capabilities/scheduled_dependency_scans {"enabled":null,"expectedUpdatedAt":"2026-11-23T09:22:58.620403Z"}`,
			}},
		{name: "a stored SLA keeps its extensions", section: "sla", document: slaDocument,
			set:  []Assignment{{Key: "urgentDays", Value: "3"}},
			want: []string{`PUT /admin/sla/bulk {"slas":[{"allowExtensions":true,"id":"s1","maxDaysToFix":3,"priority":"URGENT","severity":"CRITICAL"}]}`}},
		{name: "a new SLA gets the severity of its priority", section: "sla", document: `{"slas":null}`,
			set:  []Assignment{{Key: "importantDays", Value: "21"}},
			want: []string{`PUT /admin/sla/bulk {"slas":[{"allowExtensions":false,"maxDaysToFix":21,"priority":"IMPORTANT","severity":"HIGH"}]}`}},
		{name: "fix effort", section: "fix-effort", document: `{"fixEffort":{"id":"","easy":1,"medium":3,"hard":8}}`,
			set:  []Assignment{{Key: "hard", Value: "13"}},
			want: []string{`PUT /admin/fix-effort {"fixEffort":{"easy":1,"hard":13,"id":"","medium":3}}`}},
		{name: "scan scope", section: "scan-scope", document: `{"entitlement":{"scopingEnabled":false,"secretsMode":"follow_code"}}`,
			set:  []Assignment{{Key: "scopingEnabled", Value: "true"}},
			want: []string{`PUT /admin/scan-scope {"scopingEnabled":true}`}},
		{name: "cloud scans", section: "cloud-scans", document: `{"cspmScanCadence":"daily"}`,
			set:  []Assignment{{Key: "cspmScanCadence", Value: "weekly"}},
			want: []string{`PUT /admin/settings/cspm-scan-cadence {"cspmScanCadence":"weekly"}`}},
		{name: "a bug hunt switch does not accept the rules of engagement", section: "bughunt", document: bughuntDocument,
			set:  []Assignment{{Key: "enabled", Value: "true"}},
			want: []string{`PUT /dast/bughunt/config {"config":{"cadence":"daily","credentials":[],"enabled":true,"intensity":"low","rulesOfEngagement":{"eligibleForBounty":false,"testingAllowed":true},"scope":{"exclude":[],"include":[]},"suites":[{"suite":"port_scan"}],"vulnClasses":[]}}`}},
		{name: "a base image change before the first save", section: "base-images", document: `{"nullifyImagesEnabled":false,"policy":"never","updatedAt":"","updatedBy":""}`,
			set:  []Assignment{{Key: "policy", Value: "always_prefer_hardened"}},
			want: []string{`PUT /admin/autofix/base-images/settings {"expectedRevision":"initial","nullifyImagesEnabled":false,"policy":"always_prefer_hardened"}`}},
		{name: "usage rules keep the limits", section: "ai-usage", document: usageDocument,
			set:  []Assignment{{Key: "enforcementMode", Value: "hard_block"}},
			want: []string{`PUT /admin/settings/ai-limits/defaults {"allowedModels":[],"dailyLimitMicrocredits":50000000,"enabled":false,"enforcementMode":"hard_block","softWarningPct":80}`}},
		{name: "usage rules keep limits in cents", section: "ai-usage", document: `{"defaults":{"enabled":true,"enforcementMode":"soft_warn","softWarningPct":80,"allowedModels":[],"dailyLimitCents":5000,"monthlyLimitCents":100000}}`,
			set:  []Assignment{{Key: "softWarningPct", Value: "90"}},
			want: []string{`PUT /admin/settings/ai-limits/defaults {"allowedModels":[],"dailyLimitCents":5000,"enabled":true,"enforcementMode":"soft_warn","monthlyLimitCents":100000,"softWarningPct":90}`}},
		{name: "usage rules without a limit", section: "ai-usage", document: `{"defaults":{"enabled":true,"enforcementMode":"soft_warn","softWarningPct":80,"allowedModels":[]}}`,
			set:  []Assignment{{Key: "softWarningPct", Value: "90"}},
			want: []string{`PUT /admin/settings/ai-limits/defaults {"allowedModels":[],"enabled":true,"enforcementMode":"soft_warn","softWarningPct":90}`}},
		{name: "usage rules on a server that keeps the limits", section: "ai-usage", document: `{"defaults":{"creditPricingAvailable":true,"enabled":true,"enforcementMode":"soft_warn","softWarningPct":80,"allowedModels":[],"dailyLimitCents":5000,"dailyLimitMicrocredits":50000000}}`,
			set:  []Assignment{{Key: "softWarningPct", Value: "90"}},
			want: []string{`PUT /admin/settings/ai-limits/defaults {"allowedModels":[],"creditPricingAvailable":false,"enabled":true,"enforcementMode":"soft_warn","softWarningPct":90}`}},
		{name: "usage rules on a server without credit prices", section: "ai-usage", document: `{"defaults":{"creditPricingAvailable":false,"enabled":true,"enforcementMode":"soft_warn","softWarningPct":80,"allowedModels":[],"dailyLimitCents":5000}}`,
			set:  []Assignment{{Key: "softWarningPct", Value: "90"}},
			want: []string{`PUT /admin/settings/ai-limits/defaults {"allowedModels":[],"creditPricingAvailable":false,"enabled":true,"enforcementMode":"soft_warn","softWarningPct":90}`}},
		{name: "AI region", section: "ai-region", document: `{"inferenceRegion":"global"}`,
			set:  []Assignment{{Key: "inferenceRegion", Value: "US"}},
			want: []string{`PUT /admin/settings/inference-region {"inferenceRegion":"us"}`}},
		{name: "access keeps the other field", section: "access", document: `{"defaultInviteeRole":"builtin:viewer","teamScopedRoles":["builtin:viewer"]}`,
			set:  []Assignment{{Key: "teamScopedRoles", Value: "builtin:viewer, builtin:editor"}},
			want: []string{`PUT /admin/access/preferences {"defaultInviteeRole":"builtin:viewer","teamScopedRoles":["builtin:viewer","builtin:editor"]}`}},
		{name: "an empty token lifetime removes the limit", section: "api-tokens", document: `{"policy":{"defaultTokenLifetimeDays":90,"maxTokenLifetimeDays":90,"personalTokensEnabled":true}}`,
			set:  []Assignment{{Key: "maxTokenLifetimeDays", Value: ""}},
			want: []string{`PUT /admin/service_accounts/policy {"maxTokenLifetimeDays":null}`}},
		{name: "team sources", section: "team-sources", document: `{"preferences":{"githubTeamsEnabled":true,"repositoryPropertyEnabled":false,"tenantId":"t1"}}`,
			set:  []Assignment{{Key: "repositoryPropertyEnabled", Value: "yes"}},
			want: []string{`PUT /admin/team-source-preferences {"githubTeamsEnabled":true,"repositoryPropertyEnabled":true}`}},
		{name: "the stored value is not saved again", section: "manager", document: managerDocument,
			set: []Assignment{{Key: "chatRetentionDays", Value: "0"}, {Key: "blockedActionTypes", Value: ""}}},
	}

	spec := readSpec(t)
	covered := map[string]bool{}
	for _, tt := range tests {
		covered[tt.section] = true
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{document: tt.document, status: http.StatusOK}
			section, err := Lookup(tt.section)
			require.ErrorIs(t, err, nil)

			snapshot, err := Read(context.Background(), f.client(), section)
			require.ErrorIs(t, err, nil)
			plan, err := snapshot.Plan(tt.set)
			require.ErrorIs(t, err, nil)
			require.ErrorIs(t, Apply(context.Background(), f.client(), plan), nil)

			require.Equal(t, tt.want, f.sent)
			require.Contains(t, spec, "GET "+section.readPath)
			for _, request := range plan.Requests {
				require.Contains(t, spec, request.Method+" "+specPath(request.Path))
			}
		})
	}
	require.Len(t, covered, len(Sections), "every section has a case")
}

func specPath(path string) string {
	if strings.HasPrefix(path, "/admin/tenant-capabilities/") {
		return "/admin/tenant-capabilities/{capability}"
	}
	return path
}

// readSpec returns every "METHOD path" of the vendored API description.
func readSpec(t *testing.T) map[string]bool {
	t.Helper()
	content, err := os.ReadFile("../../spec/nullify-openapi-bundle.yaml")
	require.ErrorIs(t, err, nil)
	var document struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	require.ErrorIs(t, yaml.Unmarshal(content, &document), nil)

	routes := map[string]bool{}
	for path, methods := range document.Paths {
		for method := range methods {
			routes[strings.ToUpper(method)+" "+path] = true
		}
	}
	return routes
}

func TestPlanRefusesAWrongChange(t *testing.T) {
	tests := []struct {
		name     string
		section  string
		document string
		set      []Assignment
		wantErr  error
	}{
		{name: "unknown setting", section: "manager", document: managerDocument, set: []Assignment{{Key: "nope", Value: "1"}}, wantErr: ErrUnknownSetting},
		{name: "not a switch", section: "manager", document: managerDocument, set: []Assignment{{Key: "dailyUpdatesEnabled", Value: "maybe"}}, wantErr: ErrInvalidValue},
		{name: "not a number", section: "program", document: programDocument, set: []Assignment{{Key: "announceWindowDays", Value: "3.5"}}, wantErr: ErrInvalidValue},
		{name: "not a choice", section: "pull-requests", document: prDocument, set: []Assignment{{Key: "minPriority", Value: "LOW"}}, wantErr: ErrInvalidValue},
		{name: "not an auto merge choice", section: "pull-requests", document: prDocumentAutoMerge, set: []Assignment{{Key: "fixPullRequestAutoMergeMode", Value: "always"}}, wantErr: ErrInvalidValue},
		{name: "not a choice in a list", section: "access", document: `{"defaultInviteeRole":"builtin:viewer","teamScopedRoles":[]}`, set: []Assignment{{Key: "teamScopedRoles", Value: "builtin:admin"}}, wantErr: ErrInvalidValue},
		{name: "not JSON", section: "bughunt", document: bughuntDocument, set: []Assignment{{Key: "scope", Value: "{"}}, wantErr: ErrInvalidValue},
		{name: "two JSON values", section: "bughunt", document: bughuntDocument, set: []Assignment{{Key: "scope", Value: "{} {}"}}, wantErr: ErrInvalidValue},
		{name: "an empty switch", section: "manager", document: managerDocument, set: []Assignment{{Key: "dailyUpdatesEnabled", Value: ""}}, wantErr: ErrInvalidValue},
		{name: "the same setting twice", section: "manager", document: managerDocument, set: []Assignment{{Key: "chatRetentionDays", Value: "1"}, {Key: "chat-retention-days", Value: "2"}}, wantErr: ErrInvalidValue},
		{name: "a locked setting", section: "external-writes", document: writesDocument, set: []Assignment{{Key: "tickets", Value: "true"}}, wantErr: ErrLocked},
		{name: "push tokens that the login cannot read", section: "notifications", document: pushDocument, set: []Assignment{{Key: "securitySlackChannel", Value: "C2"}}, wantErr: ErrLocked},
		{name: "extensions of an SLA that does not exist", section: "sla", document: `{"slas":[]}`, set: []Assignment{{Key: "urgentExtensions", Value: "true"}}, wantErr: ErrInvalidValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{document: tt.document}
			section, err := Lookup(tt.section)
			require.ErrorIs(t, err, nil)
			snapshot, err := Read(context.Background(), f.client(), section)
			require.ErrorIs(t, err, nil)

			_, err = snapshot.Plan(tt.set)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestReadRefusesAnUnknownResponse(t *testing.T) {
	tests := []struct {
		name     string
		section  string
		document string
	}{
		{name: "no object", section: "manager", document: `{}`},
		{name: "no value of a write", section: "external-writes", document: `{"externalWrites":{}}`},
		{name: "no alert rules", section: "notifications", document: `{}`},
		{name: "no list of features", section: "features", document: `{}`},
		{name: "a feature without a name", section: "features", document: `{"capabilities":[{}]}`},
		{name: "an SLA without a priority", section: "sla", document: `{"slas":[{"id":"s1"}]}`},
		{name: "two SLAs of one priority", section: "sla", document: `{"slas":[{"priority":"URGENT"},{"priority":"URGENT"}]}`},
		{name: "not an object", section: "manager", document: `[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeAPI{document: tt.document}
			section, err := Lookup(tt.section)
			require.ErrorIs(t, err, nil)

			_, err = Read(context.Background(), f.client(), section)

			require.ErrorIs(t, err, ErrUnreadable)
		})
	}
}

func TestApplyStopsAtAConflict(t *testing.T) {
	f := &fakeAPI{status: http.StatusConflict}
	plan := Plan{Section: "features", Requests: []Request{{Method: http.MethodPut, Path: "/a"}, {Method: http.MethodPut, Path: "/b"}}}

	err := Apply(context.Background(), f.client(), plan)

	var apiErr *apierror.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusConflict, apiErr.StatusCode)
	require.Len(t, f.sent, 1)
}

func TestUsageRulesNeverShowMoney(t *testing.T) {
	f := &fakeAPI{document: usageDocument}
	section, err := Lookup("ai-usage")
	require.ErrorIs(t, err, nil)

	snapshot, err := Read(context.Background(), f.client(), section)
	require.ErrorIs(t, err, nil)
	shown, err := json.Marshal(snapshot.Settings)

	require.ErrorIs(t, err, nil)
	require.NotContains(t, string(shown), "Microcredits")
}

func TestPlanHidesASecret(t *testing.T) {
	f := &fakeAPI{document: destinationsDocument}
	section, err := Lookup("threat-notifications")
	require.ErrorIs(t, err, nil)
	snapshot, err := Read(context.Background(), f.client(), section)
	require.ErrorIs(t, err, nil)

	plan, err := snapshot.Plan([]Assignment{{Key: "microsoftTeamsWebhookUrl", Value: "https://example.com/hook"}})

	require.ErrorIs(t, err, nil)
	require.True(t, plan.Secret)
	require.Equal(t, "(hidden)", plan.Changes[0].After)
}
