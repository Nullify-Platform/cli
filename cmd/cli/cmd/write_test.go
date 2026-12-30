package cmd

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/pentest"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

const (
	fakeRepositories = `{"repositories":[{"repository":"payments-api","repositoryId":"200000001","isEnrolled":true,"owner":"acme"}]}`
	fakeManager      = `{"settings":{"groundRules":"Ask first","updatedAt":"2026-11-09T02:26:41Z"}}`
	fakeBughunt      = `{"config":{"id":"b1","enabled":false,"intensity":"low","scope":{"include":[],"exclude":[]},"suites":[],"credentials":[],"vulnClasses":[],"scheduleDecision":{"decidedAt":"2026-12-24T22:05:58Z","proceed":false,"skipReason":"invalid-scope"}},"ownershipVerification":{"status":"verified"}}`
	fakeTeams        = `{"teams":[{"id":"t1","name":"Payments","groundRules":[{"id":"r1","title":"Reviews","description":"Two approvals"}]}]}`
	fakeApplication  = `{"application":{"id":"app-1","name":"Payments API","webServices":[{"id":"ws-1","targets":[{"targetId":"tg-1"}]}]}}`
	fakeTarget       = `{"target":{"id":"tg-1","type":"PUBLIC","host":"staging.example.dev","isProd":false,"nonProductionConfirmedAt":"2026-12-01T00:00:00Z"}}`
)

var fakeReads = map[string]string{
	"/admin/installations":                          `{"installations":[{"name":"acme","provider":{"id":"GitHub","github":{}},"queryParameters":{"githubOwnerId":"1001001"}}]}`,
	"/admin/repositories":                           fakeRepositories,
	"/admin/manager/settings":                       fakeManager,
	"/admin/teams":                                  fakeTeams,
	"/dast/bughunt/config":                          fakeBughunt,
	"/dast/bughunt/scans":                           `{"scans":[],"totalCount":0}`,
	"/dast/applications/app-1":                      fakeApplication,
	"/dast/targets/tg-1":                            fakeTarget,
	"/manager/strategy":                             `{"quarters":[{"label":"Q1","goals":"One"},{"label":"Q2","goals":"Two"}]}`,
	"/manager/workflows":                            `{"enabled":true,"supported":true,"workflows":[{"id":"w1","updatedAt":"2026-12-01T00:00:00Z"}]}`,
	"/orchestrator/pull-request-exemptions":         `{"exemptions":[{"id":"old","pullRequestNumber":42,"removedAt":"2026-12-01T00:00:00Z"},{"id":"e1","pullRequestNumber":42}]}`,
	"/sast/pr-work":                                 `{"items":[{"subjectId":"w1","state":"unresolved","holds":["worker outcome unknown"]}]}`,
	"/sast/pr-work/w1":                              `{"service":"sast","subjectId":"w1","attemptId":"at-1","generation":2,"version":3,"digest":"d1","runtimeId":"rt-1","invocationId":null,"state":"unresolved","holds":["worker outcome unknown"]}`,
	"/scpm/settings":                                `{"cooldownEnabled":true,"cooldownDays":7,"cooldownWarnOnly":false}`,
	"/admin/pr-gate-settings":                       `{"enabled":false,"findingsPolicy":"none","minPriority":"URGENT","prReviewsEnabled":false}`,
	"/dast/pentest/applications/app-1/schedule":     `{"schedule":{"id":"sch-1","status":"active"}}`,
	"/manager/threat-investigations/inv-1/progress": `{"stages":[],"terminal":true}`,
}

// TestCommandsSendTheRequest runs each command through the root command and records the writes that reach the API.
func TestCommandsSendTheRequest(t *testing.T) {
	tests := []struct {
		args string
		want string
	}{
		{args: "campaigns create --title Urgent --type dependencies --priority urgent --repository-id acme/payments-api --start 2027-01-01", want: `POST /manager/campaigns {"endDate":"2027-04-01T00:00:00Z","isActive":true,"priorityLabels":["URGENT"],"repositoryIds":["200000001"],"startDate":"2027-01-01T00:00:00Z","title":"Urgent","types":["Dependencies"]}`},
		{args: "campaigns edit c1 --end 2027-03-31 --team=", want: `PATCH /manager/campaigns/c1 {"endDate":"2027-03-31T23:59:59Z","noEndDate":false,"teamIDs":[]}`},
		{args: "campaigns pause c1", want: `PATCH /manager/campaigns/c1 {"isActive":false}`},
		{args: "campaigns resume c1", want: `PATCH /manager/campaigns/c1 {"isActive":true}`},
		{args: "campaigns delete c1 --yes", want: `DELETE /manager/campaigns/c1 `},
		{args: "campaigns retry c1 r1", want: `POST /manager/campaigns/c1/runs/r1/retry `},
		{args: "proposals accept p1", want: `POST /manager/proposals/decision {"decision":"accept","proposalId":"p1"}`},
		{args: "proposals reject p1", want: `POST /manager/proposals/decision {"decision":"reject","proposalId":"p1"}`},
		{args: "strategy accept s1", want: `POST /manager/strategy/proposal/decision {"decision":"accept","strategyId":"s1"}`},
		{args: "strategy generate", want: `POST /manager/strategy/trigger `},
		{args: "strategy edit Q2 --goals Three", want: `PATCH /manager/strategy {"quarters":[{"goals":"One","label":"Q1"},{"goals":"Three","label":"Q2"}]}`},
		{args: "actions answer a1 --option approve --reason ok", want: `POST /manager/action-items/a1/answer {"answer":{"optionId":"approve","reason":"ok"}}`},
		{args: "actions dismiss a1 --reason later", want: `POST /manager/action-items/a1/dismiss {"disposition":"not_now","reason":"later"}`},
		{args: "actions snooze a1 --reason freeze", want: `POST /manager/action-items/a1/snooze {"durationDays":7,"reason":"freeze"}`},
		{args: "actions reopen a1 --reason back", want: `POST /manager/action-items/a1/reopen {"reason":"back"}`},
		{args: "actions assign a1 --team t1", want: `POST /manager/action-items/a1/assign-team {"teamId":"t1"}`},
		{args: "actions assign-repository a1 --team t1", want: `POST /manager/action-items/a1/assign-repo {"teamId":"t1"}`},
		{args: "ways-of-working set Hello", want: `PUT /admin/manager/settings {"expectedUpdatedAt":"2026-11-09T02:26:41Z","groundRules":"Hello"}`},
		{args: "ways-of-working add --team t1 --title Freeze --description December", want: `PUT /admin/teams/t1/ground-rules {"groundRules":[{"description":"Two approvals","id":"r1","title":"Reviews"},{"description":"December","id":"","title":"Freeze"}]}`},
		{args: "ways-of-working remove r1 --team t1", want: `PUT /admin/teams/t1/ground-rules {"groundRules":[]}`},
		{args: "ways-of-working disable-workflow w1", want: `PATCH /manager/workflows/w1 {"disabled":true,"expectedUpdatedAt":"2026-12-01T00:00:00Z"}`},
		{args: "settings set pull-requests prReviewsEnabled=true", want: `PUT /admin/pr-gate-settings {"enabled":false,"findingsPolicy":"none","minPriority":"URGENT","prReviewsEnabled":true}`},
		{args: "settings set dependencies internalNamespaces=@@acme,@tools", want: `PUT /scpm/settings {"cooldownDays":7,"cooldownEnabled":true,"internalNamespaces":["@acme","@tools"]}`},
		{args: "threat investigate th1 --again", want: `POST /manager/threats/th1/investigate {"action":"reinvestigate"}`},
		{args: "threat remediate inv-1", want: `PATCH /manager/threat-investigations/inv-1 {"action":"activate"}`},
		{args: "threat refresh-impact inv-1", want: `PATCH /manager/threat-investigations/inv-1 {"action":"refresh_impact"}`},
		{args: "threat retry inv-1 --stage impact", want: `POST /manager/threat-investigations/inv-1/retry {"stage":"impact"}`},
		{args: "bughunt enable", want: `PUT /dast/bughunt/config {"config":{"credentials":[],"enabled":true,"intensity":"low","scope":{"exclude":[],"include":[]},"suites":[],"vulnClasses":[]}}`},
		{args: "bughunt run --suite port_scan --intensity high", want: `POST /dast/bughunt/suites/port_scan/run-now {"intensity":"high"}`},
		{args: "bughunt stop s1", want: `POST /dast/bughunt/scans/s1/stop `},
		{args: "pentest stop s1", want: `POST /dast/pentest/scans/s1/stop `},
		{args: "pentest schedule set app-1 --cadence weekly --first-run 2100-01-04 --credential cred-1", want: `PUT /dast/pentest/applications/app-1/schedule {"cadence":"weekly","credentialIds":["cred-1"],"deployment":{"targetId":"tg-1","webServiceId":"ws-1"},"firstDueAt":"2100-01-04T00:00:00Z","stages":["tools","auth-matrix","exploit-analysis"]}`},
		{args: "pentest schedule remove app-1", want: `DELETE /dast/pentest/applications/app-1/schedule `},
		{args: "autofix retry b1", want: `POST /orchestrator/autofix/batch/b1/retry {"mode":"failed_only"}`},
		{args: "autofix stop b1 --reason freeze", want: `POST /orchestrator/autofix/batch/b1/stop {"reason":"freeze"}`},
		{args: "pr-reviews start 42 --repository-id acme/payments-api", want: `POST /orchestrator/repositories/200000001/pull-requests/42/reviews `},
		{args: "pr-reviews exempt 42 --repository-id acme/payments-api --head-sha abc --reason hotfix", want: `POST /orchestrator/repositories/200000001/pull-requests/42/exempt {"headSha":"abc","reason":"hotfix"}`},
		{args: "pr-reviews remove-exemption 42 --repository-id acme/payments-api --reason done", want: `POST /orchestrator/repositories/200000001/pull-requests/42/remove-exemption {"exemptionId":"e1","reason":"done"}`},
		{args: "scan repository --repository-id acme/payments-api --type sast,secrets", want: `POST /orchestrator/repositories/200000001/scans {"services":["sast","secrets"]}`},
		{args: "scan rescan-failed", want: `POST /orchestrator/scans/rescan-failed {}`},
		{args: "scan rescan-failed --service sca --service SAST --limit 50", want: `POST /orchestrator/scans/rescan-failed {"limit":50,"services":["sca","sast"]}`},
		{args: "fix-work refresh w1 --service sast", want: `POST /sast/pr-work/w1/evidence {"expectedAttemptId":"at-1","expectedGeneration":2,"expectedVersion":3,"expectedDigest":"d1","expectedRuntimeId":"rt-1","expectedInvocationId":null,"reason":"","confirm":false}`},
		{args: "fix-work abandon w1 --service sast --reason gone --yes", want: `POST /sast/pr-work/w1/abandon {"expectedAttemptId":"at-1","expectedGeneration":2,"expectedVersion":3,"expectedDigest":"d1","expectedRuntimeId":"rt-1","expectedInvocationId":null,"reason":"gone","confirm":true}`},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			writes := recordWrites(t)

			_, err := runLeafCommand(t, strings.Fields(tt.args)...)

			require.ErrorIs(t, err, nil)
			require.Equal(t, []string{tt.want}, *writes)
		})
	}
}

func TestDryRunSendsNothing(t *testing.T) {
	tests := []struct {
		args string
		want string
	}{
		{args: "campaigns pause c1 --dry-run -o json", want: `"path": "/manager/campaigns/c1"`},
		{args: "campaigns delete c1 --dry-run -o json", want: `"method": "DELETE"`},
		{args: "settings set manager groundRules=Hello --dry-run -o json", want: `"saved": false`},
		{args: "ways-of-working remove r1 --team t1 --dry-run -o json", want: `"path": "/admin/teams/t1/ground-rules"`},
		{args: "fix-work abandon w1 --service sast --reason gone --dry-run -o json", want: `"path": "/sast/pr-work/w1/abandon"`},
		{args: "bughunt disable --dry-run -o json", want: `"changes": []`},
		{args: "pentest schedule set app-1 --cadence weekly --first-run 2100-01-04 --credential cred-1 --dry-run -o json", want: `"method": "PUT"`},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			writes := recordWrites(t)

			out, err := runLeafCommand(t, strings.Fields(tt.args)...)

			require.ErrorIs(t, err, nil)
			require.Contains(t, out, tt.want)
			require.Empty(t, *writes)
		})
	}
}

func TestCommandsRefuseAWrongUse(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{name: "a campaign for every finding", args: []string{"campaigns", "create", "--title", "All"}, wantErr: errNoCampaignScope},
		{name: "a campaign type that does not exist", args: []string{"campaigns", "create", "--title", "x", "--type", "bughunt"}, wantErr: errInvalidChoice},
		{name: "a wrong date", args: []string{"campaigns", "edit", "c1", "--end", "tomorrow"}, wantErr: errInvalidDate},
		{name: "an edit without a change", args: []string{"campaigns", "edit", "c1"}, wantErr: errNothingToChange},
		{name: "a deletion that is not confirmed", args: []string{"campaigns", "delete", "c1"}, wantErr: errNeedConfirmation},
		{name: "an empty answer", args: []string{"actions", "answer", "a1", "--reason", "ok"}, wantErr: errNoAnswer},
		{name: "text and a file", args: []string{"ways-of-working", "set", "Hello", "--file", "x.md"}, wantErr: errOneTextSource},
		{name: "a team that does not exist", args: []string{"ways-of-working", "show", "--team", "t9"}, wantErr: errTeamNotFound},
		{name: "a rule that does not exist", args: []string{"ways-of-working", "remove", "r9", "--team", "t1"}, wantErr: errRuleNotFound},
		{name: "a workflow that does not exist", args: []string{"ways-of-working", "enable-workflow", "w9"}, wantErr: errWorkflowNotFound},
		{name: "a quarter that does not exist", args: []string{"strategy", "edit", "Q9", "--goals", "x"}, wantErr: errQuarterNotFound},
		{name: "a setting without a value", args: []string{"settings", "set", "manager", "groundRules"}, wantErr: errInvalidAssignment},
		{name: "a wrong pull request number", args: []string{"pr-reviews", "start", "main", "--repository-id", "acme/payments-api"}, wantErr: errInvalidPullRequest},
		{name: "an exemption that does not exist", args: []string{"pr-reviews", "remove-exemption", "7", "--repository-id", "acme/payments-api", "--reason", "x"}, wantErr: errNoExemption},
		{name: "a schedule in the past", args: []string{"pentest", "schedule", "set", "app-1", "--cadence", "weekly", "--first-run", "2020-01-01", "--credential", "c"}, wantErr: pentest.ErrFirstRunInPast},
		{name: "a scanner that does not exist", args: []string{"scan", "rescan-failed", "--service", "dast"}, wantErr: errInvalidChoice},
		{name: "a kind of fix that does not exist", args: []string{"fix-work", "list", "--service", "secrets"}, wantErr: errInvalidChoice},
		{name: "a fix without an ID", args: []string{"fix-work", "show", "", "--service", "sast"}, wantErr: errEmptyFixWorkID},
		{name: "an abandoned fix that is not confirmed", args: []string{"fix-work", "abandon", "w1", "--service", "sast", "--reason", "gone"}, wantErr: errNeedConfirmation},
		{name: "a wrong retry stage", args: []string{"threat", "retry", "inv-1", "--stage", "none"}, wantErr: errInvalidChoice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writes := recordWrites(t)

			_, err := runLeafCommand(t, tt.args...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Empty(t, *writes)
		})
	}
}

func TestScanResults(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		answer   string
		want     string
		wantErr  error
		wantCode int
	}{
		{name: "nothing failed", args: []string{"scan", "rescan-failed", "-o", "table"}, answer: `{"total_candidates":0,"candidates":[]}`,
			want: "No repository needs another scan."},
		{name: "every scan started", args: []string{"scan", "rescan-failed", "-o", "table"}, answer: `{"total_candidates":2,"selected_count":2,"dispatched_count":2,"candidates":[]}`,
			want: "Started: 2."},
		{name: "a scan could not start", args: []string{"scan", "rescan-failed", "-o", "table"}, answer: `{"total_candidates":1,"selected_count":1,"error_count":1,"candidates":[{"repository_id":"200000001","error":"no access"}]}`,
			want: "200000001: no access", wantErr: errRescanFailed, wantCode: ExitFindings},
		{name: "a scan that waits for setup", args: []string{"scan", "repository", "--repository-id", "acme/payments-api", "-o", "table"}, answer: `{"branch":"main","queued":true,"waitsForSetup":true,"runId":""}`,
			want: "starts by itself when setup of the organization ends"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recordWrites(t)
			reads := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return reads.RoundTrip(r)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tt.answer)), Request: r}, nil
			})

			out, err := runLeafCommand(t, tt.args...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCode, ExitCodeForError(err))
			require.Contains(t, out, tt.want)
		})
	}
}

func TestClosedCampaignEndsNow(t *testing.T) {
	now := time.Date(2026, 12, 25, 9, 30, 0, 0, time.UTC)

	in := closedCampaign(now)

	require.Equal(t, api.PatchManagerCampaignsCampaignIdInput{EndDate: new("2026-12-25T09:30:00Z"), NoEndDate: new(false)}, in)
}

func TestBughuntStatusSaysWhyNoHuntStarted(t *testing.T) {
	recordWrites(t)

	out, err := runLeafCommand(t, "bughunt", "status", "-o", "table")

	require.ErrorIs(t, err, nil)
	require.Contains(t, out, "invalid-scope")
}

func TestSettingsGetFailsWhenASectionIsNotReadable(t *testing.T) {
	recordWrites(t)

	out, err := runLeafCommand(t, "settings", "get", "-o", "json")

	require.Equal(t, ExitNetworkError, ExitCodeForError(err))
	require.Contains(t, out, `"value": "Ask first"`)
}

// recordWrites answers reads from fakeReads and returns the writes that the commands of this test send.
func recordWrites(t *testing.T) *[]string {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
	savedToken := nullifyToken
	t.Cleanup(func() { nullifyToken = savedToken })
	nullifyToken = "explicit"

	writes := []string{}
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, `{}`
		if r.Method == http.MethodGet {
			stored, ok := fakeReads[r.URL.Path]
			body = stored
			if !ok {
				status, body = http.StatusNotFound, `{}`
			}
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
		sent := []byte{}
		if r.Body != nil {
			var err error
			sent, err = io.ReadAll(r.Body)
			require.ErrorIs(t, err, nil)
		}
		writes = append(writes, r.Method+" "+r.URL.Path+" "+string(sent))
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	return &writes
}

// runLeafCommand runs one command of the root command in this process, and gives its flags their defaults again.
func runLeafCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd, rest, err := rootCmd.Find(args)
	require.ErrorIs(t, err, nil)
	require.ErrorIs(t, cmd.ParseFlags(rest), nil)
	t.Cleanup(func() { cmd.Flags().VisitAll(resetFlag) })
	require.ErrorIs(t, cmd.ValidateRequiredFlags(), nil)
	require.ErrorIs(t, cmd.ValidateArgs(cmd.Flags().Args()), nil)

	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	t.Cleanup(func() { cmd.SetOut(nil); cmd.SetErr(nil) })
	cmd.SetContext(context.Background())
	runErr := cmd.RunE(cmd, cmd.Flags().Args())
	return out.String(), runErr
}

func resetFlag(f *pflag.Flag) {
	if list, ok := f.Value.(pflag.SliceValue); ok {
		_ = list.Replace(nil)
	} else {
		_ = f.Value.Set(f.DefValue)
	}
	f.Changed = false
}
