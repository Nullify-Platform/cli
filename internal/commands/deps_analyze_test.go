package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/ci"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/scan"
	"github.com/nullify-platform/cli/internal/scan/manifest"
	"github.com/stretchr/testify/require"
)

func dep(name string) scan.ChangedDep {
	return scan.ChangedDep{Ecosystem: manifest.EcosystemNPM, Name: name, Version: "1.0.0", Kind: scan.KindAdded}
}

func TestCheckFailOn(t *testing.T) {
	cases := []struct {
		name     string
		failOn   string
		verdict  Verdict
		wantErr  bool
		wantExit int
	}{
		{"none_benign", "none", VerdictBenign, false, 0},
		{"none_malicious", "none", VerdictMalicious, false, 0}, // none never fails
		{"none_empty", "none", "", false, 0},
		{"default_benign", "malicious", VerdictBenign, false, 0},
		{"default_vulnerable", "malicious", VerdictVulnerable, false, 0},
		{"default_suspicious", "malicious", VerdictSuspicious, false, 0},
		{"default_malicious", "malicious", VerdictMalicious, true, exitMaliciousFound},
		{"vuln_threshold_vuln", "vulnerable", VerdictVulnerable, true, exitVulnerableFound},
		{"vuln_threshold_benign", "vulnerable", VerdictBenign, false, 0},
		{"susp_threshold_susp", "suspicious", VerdictSuspicious, true, exitSuspiciousFound},
		{"susp_threshold_vuln", "suspicious", VerdictVulnerable, false, 0},
		{"empty_verdict_never_fails", "vulnerable", "", false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			worst := classifyVerdict(c.verdict, dep("x"))
			err := checkFailOn(c.failOn, worst)
			if (err != nil) != c.wantErr {
				t.Fatalf("checkFailOn(%q, %q) err = %v, wantErr %v", c.failOn, c.verdict, err, c.wantErr)
			}
			if c.wantErr {
				assertExitCode(t, err, c.wantExit)
			}
		})
	}
}

func TestClassifyVerdict_InconclusiveIsNotMalicious(t *testing.T) {
	worst := classifyVerdict(VerdictInconclusive, dep("x"))
	require.Zero(t, worst.rank)
	require.NoError(t, checkFailOn("vulnerable", worst))
}

func TestDepsGateResult(t *testing.T) {
	answered := func(name string, status string, verdict Verdict) analyzedDep {
		return analyzedDep{Dep: dep(name), Resp: &depVerdict{Status: status, Verdict: verdict, AnalysisAvailable: true}}
	}
	failed := func(name string) analyzedDep {
		return analyzedDep{Dep: dep(name), Err: "scpm 500"}
	}
	cases := []struct {
		name     string
		failOn   string
		analyzed []analyzedDep
		wantExit int
	}{
		{"every dependency benign", "malicious", []analyzedDep{answered("a", "complete", VerdictBenign)}, 0},
		{"a malicious dependency", "malicious", []analyzedDep{answered("a", "complete", VerdictMalicious)}, exitMaliciousFound},
		{"a suspicious dependency at a suspicious gate", "suspicious", []analyzedDep{answered("a", "complete", VerdictSuspicious)}, exitSuspiciousFound},
		{"a vulnerable dependency at a vulnerable gate", "vulnerable", []analyzedDep{answered("a", "complete", VerdictVulnerable)}, exitVulnerableFound},
		{"an unrecognised verdict fails closed", "malicious", []analyzedDep{answered("a", "complete", "brand_new_label")}, exitMaliciousFound},
		{"a version the index never indexed is incomplete", "malicious", []analyzedDep{answered("a", "unknown", "")}, exitTransientFailure},
		{"a version the index never analysed is incomplete", "malicious", []analyzedDep{answered("a", "none", "")}, exitTransientFailure},
		{"a queued analysis without --wait is incomplete", "malicious", []analyzedDep{answered("a", "queued", "")}, exitTransientFailure},
		{"a running analysis without --wait is incomplete", "malicious", []analyzedDep{answered("a", "tier2_running", "")}, exitTransientFailure},
		{"an inconclusive verdict is incomplete", "malicious", []analyzedDep{answered("a", "complete", VerdictInconclusive)}, exitTransientFailure},
		{"a lookup that failed is incomplete", "malicious", []analyzedDep{failed("a")}, exitTransientFailure},
		{"a verdict below the gate does not hide an incomplete one", "malicious", []analyzedDep{answered("a", "complete", VerdictSuspicious), answered("b", "unknown", "")}, exitTransientFailure},
		{"a malicious verdict outranks an incomplete one", "malicious", []analyzedDep{answered("a", "unknown", ""), answered("b", "complete", VerdictMalicious)}, exitMaliciousFound},
		{"--fail-on none never fails", "none", []analyzedDep{answered("a", "unknown", ""), answered("b", "complete", VerdictMalicious)}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := depsGateResult(c.analyzed, c.failOn)
			if c.wantExit == 0 {
				require.NoError(t, err)
				return
			}
			assertExitCode(t, err, c.wantExit)
		})
	}
}

func TestClassifyVerdict_UnknownFailsClosed(t *testing.T) {
	worst := classifyVerdict(Verdict("brand_new_label"), dep("evil"))
	if worst.rank != 4 {
		t.Fatalf("unknown verdict rank = %d, want 4 (malicious)", worst.rank)
	}
	// Crosses every threshold except none.
	if err := checkFailOn("malicious", worst); err == nil {
		t.Error("unknown verdict should fail --fail-on=malicious")
	}
	if err := checkFailOn("vulnerable", worst); err == nil {
		t.Error("unknown verdict should fail --fail-on=vulnerable")
	}
	if err := checkFailOn("none", worst); err != nil {
		t.Errorf("unknown verdict should NOT fail --fail-on=none, got %v", err)
	}
	assertExitCode(
		t,
		checkFailOn("malicious", worst),
		exitMaliciousFound,
	)
}

func assertExitCode(t *testing.T, err error, want int) {
	t.Helper()

	coded, ok := err.(interface{ ExitCode() int })
	if !ok {
		t.Fatalf("error %T does not provide an exit code", err)
	}
	if got := coded.ExitCode(); got != want {
		t.Errorf("exit code = %d, want %d", got, want)
	}
}

func TestRenderResults_AlignmentWithFailure(t *testing.T) {
	// A middle failure must not shift verdicts onto the wrong dep — the
	// JSON path encodes one entry per dep with its own outcome.
	analyzed := []analyzedDep{
		{Dep: dep("a"), Resp: &depVerdict{Status: "complete", Verdict: VerdictBenign}},
		{Dep: dep("b"), Err: "scpm 500"},
		{Dep: dep("c"), Resp: &depVerdict{Status: "complete", Verdict: VerdictMalicious}},
	}
	// text + json render without panicking / mismatching lengths.
	if err := renderResults("text", analyzed); err != nil {
		t.Fatalf("text render: %v", err)
	}
	if err := renderResults("json", analyzed); err != nil {
		t.Fatalf("json render: %v", err)
	}
	if err := renderResults("bogus", analyzed); err == nil {
		t.Error("expected error for unknown format")
	}
}

func TestResolveCommitRevisionBoundary(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return strings.TrimSpace(string(out))
	}
	git("init", "--initial-branch=main")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "Test")
	git("config", "commit.gpgsign", "false")
	git("commit", "--allow-empty", "-m", "base")
	base := git("rev-parse", "HEAD")
	git("commit", "--allow-empty", "-m", "head")
	head := git("rev-parse", "HEAD")

	for _, tt := range []struct {
		name, ref, want string
		wantErr         error
	}{
		{"sha", base, base, nil},
		{"branch", "main", head, nil},
		{"relative", "HEAD~", base, nil},
		{"help", "--help", "", lib.ErrGitRefOption},
		{"short option", "-q", "", lib.ErrGitRefOption},
		{"output option", "--output=unexpected", "", lib.ErrGitRefOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveCommit(ctx, repo, tt.ref)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRunDepsAnalyzeRejectsAnUnknownFailOn(t *testing.T) {
	cases := []struct {
		failOn   string
		wantExit int
	}{
		{"vulnerble", exitInvalidInvocation},
		{"MALICIOUS", exitInvalidInvocation},
		{"", exitInvalidInvocation},
	}
	for _, c := range cases {
		t.Run(c.failOn, func(t *testing.T) {
			client := &api.Client{BaseURL: "https://api.acme.nullify.ai"}
			err := runDepsAnalyze(context.Background(), client, depsAnalyzeOpts{FailOn: c.failOn, RepoPath: t.TempDir()})

			assertExitCode(t, err, c.wantExit)
			require.ErrorContains(t, err, "--fail-on")
		})
	}
}

func TestValidateFailOnAcceptsEveryDocumentedValue(t *testing.T) {
	for _, failOn := range []string{"vulnerable", "suspicious", "malicious", "none"} {
		t.Run(failOn, func(t *testing.T) {
			require.NoError(t, validateFailOn(failOn))
		})
	}
}

// batchServer serves the batch dependency query with answer, records every
// request in order, and refuses the staff-only analysis trigger the way
// production does.
type batchServer struct {
	mu           sync.Mutex
	batches      [][]string
	analyzeCalls atomic.Int32
	query        string
}

func newBatchServer(t *testing.T, answer func(call int, p models.EndpointsBatchQueryDependencyPackage) map[string]any) (*batchServer, *httptest.Server) {
	t.Helper()
	bs := &batchServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/scpm/dependencies/analyze" {
			bs.analyzeCalls.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"forbidden"}`))
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/scpm/dependencies/query/batch" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var in models.EndpointsBatchQueryDependenciesInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		bs.mu.Lock()
		names := make([]string, len(in.Packages))
		for i, p := range in.Packages {
			names[i] = p.Name
		}
		bs.batches = append(bs.batches, names)
		call := len(bs.batches)
		bs.query = r.URL.RawQuery
		bs.mu.Unlock()

		results := make([]map[string]any, len(in.Packages))
		for i, p := range in.Packages {
			row := map[string]any{"ecosystem": p.Ecosystem, "name": p.Name, "version": p.Version}
			for k, v := range answer(call, p) {
				row[k] = v
			}
			results[i] = row
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(srv.Close)
	return bs, srv
}

func completeBenign(int, models.EndpointsBatchQueryDependencyPackage) map[string]any {
	return map[string]any{"analysisStatus": "complete", "found": true, "isMalicious": false, "malwareVerdict": "benign", "vulnerabilities": []any{}}
}

func TestDepsAnalyzeNeverCallsTheStaffOnlyAnalysisTrigger(t *testing.T) {
	bs, srv := newBatchServer(t, completeBenign)
	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client(), DefaultParams: map[string]string{"githubOwnerId": "42"}}

	got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("a"), dep("b")}, depsAnalyzeOpts{Wait: true}, io.Discard)

	require.NoError(t, depsGateResult(got, "malicious"))
	require.Zero(t, bs.analyzeCalls.Load())
	require.Equal(t, [][]string{{"a", "b"}}, bs.batches)
	require.Equal(t, "githubOwnerId=42", bs.query)
}

func TestVerdictFromResult(t *testing.T) {
	yes, no := true, false
	str := func(s string) *string { return &s }
	malwareVuln := []models.EndpointsBatchQueryVulnInfo{{IsMalware: &yes}}
	plainVuln := []models.EndpointsBatchQueryVulnInfo{{AdvisoryID: str("GHSA-x")}}
	cases := []struct {
		name string
		row  models.EndpointsBatchQueryDependencyResult
		want depVerdict
	}{
		{"a benign complete analysis", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("benign"), IsMalicious: &no}, depVerdict{"complete", VerdictBenign, true}},
		{"a complete analysis with no verdict and no malware is benign", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), IsMalicious: &no}, depVerdict{"complete", VerdictBenign, true}},
		{"a confirmed malicious verdict", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("confirmed_malicious"), IsMalicious: &yes}, depVerdict{"complete", VerdictMalicious, true}},
		{"a suspicious verdict", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("suspicious")}, depVerdict{"complete", VerdictSuspicious, true}},
		{"the malicious flag outranks a benign verdict", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("benign"), IsMalicious: &yes}, depVerdict{"complete", VerdictMalicious, true}},
		{"a malware advisory on a version the index has not analysed", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("none"), Vulnerabilities: malwareVuln}, depVerdict{"none", VerdictMalicious, true}},
		{"a benign version with a known vulnerability is vulnerable", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("benign"), Vulnerabilities: plainVuln}, depVerdict{"complete", VerdictVulnerable, true}},
		{"a suspicious version with a known vulnerability stays suspicious", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("suspicious"), Vulnerabilities: plainVuln}, depVerdict{"complete", VerdictSuspicious, true}},
		{"an inconclusive verdict stays inconclusive", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("complete"), MalwareVerdict: str("inconclusive")}, depVerdict{"complete", VerdictInconclusive, true}},
		{"a queued analysis has no verdict", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("queued")}, depVerdict{"queued", "", true}},
		{"a never-indexed version has no verdict", models.EndpointsBatchQueryDependencyResult{AnalysisStatus: str("unknown"), Found: &no}, depVerdict{"unknown", "", true}},
		{"a row with no status has no verdict", models.EndpointsBatchQueryDependencyResult{}, depVerdict{"", "", true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, *verdictFromResult(c.row, true))
		})
	}
}

func TestDepsAnalyzeWithoutMalwareAnalysis(t *testing.T) {
	vulnerable := map[string]any{"analysisStatus": "none", "vulnerabilities": []any{map[string]any{"advisoryId": "GHSA-x"}}}
	tests := []struct {
		name        string
		answer      string
		row         map[string]any
		failOn      string
		wantVerdict Verdict
		wantCode    int
	}{
		{name: "a clean version passes and is not benign", answer: `false`, row: map[string]any{"analysisStatus": "none"}, failOn: "vulnerable", wantVerdict: VerdictNotAnalysed},
		{name: "a vulnerable version passes the default gate", answer: `false`, row: vulnerable, failOn: "malicious", wantVerdict: VerdictVulnerable},
		{name: "a vulnerable version fails a vulnerable gate", answer: `false`, row: vulnerable, failOn: "vulnerable", wantVerdict: VerdictVulnerable, wantCode: exitVulnerableFound},
		{name: "a known malicious version fails", answer: `false`, row: map[string]any{"analysisStatus": "none", "isMalicious": true}, failOn: "malicious", wantVerdict: VerdictMalicious, wantCode: exitMaliciousFound},
		{name: "advisories that were not checked are incomplete", answer: `false`, row: map[string]any{"analysisStatus": "none", "advisoriesUnavailable": true}, failOn: "malicious", wantCode: exitTransientFailure},
		{name: "an index that did not answer is incomplete", answer: `false`, row: map[string]any{"analysisStatus": "unknown"}, failOn: "malicious", wantCode: exitTransientFailure},
		{name: "a version never analysed is incomplete where analysis exists", answer: `true`, row: map[string]any{"analysisStatus": "none"}, failOn: "malicious", wantCode: exitTransientFailure},
		{name: "a server that does not say has analysis", answer: `null`, row: map[string]any{"analysisStatus": "none"}, failOn: "malicious", wantCode: exitTransientFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			row := map[string]any{"ecosystem": "npm", "name": "a", "version": "1.0.0"}
			maps.Copy(row, tt.row)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"packageAnalysisAvailable": json.RawMessage(tt.answer), "results": []any{row}})
			}))
			defer srv.Close()
			client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}

			got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("a")}, depsAnalyzeOpts{}, io.Discard)

			require.Len(t, got, 1)
			require.Equal(t, tt.wantVerdict, got[0].Resp.Verdict)
			var gate exitErr
			errors.As(depsGateResult(got, tt.failOn), &gate)
			require.Equal(t, tt.wantCode, gate.Code)
		})
	}
}

func TestIsPending(t *testing.T) {
	cases := []struct {
		v    depVerdict
		want bool
	}{
		{depVerdict{Status: "queued"}, true},
		{depVerdict{Status: "tier2_running"}, true},
		{depVerdict{Status: "complete"}, false},
		{depVerdict{Status: "none"}, false},
		{depVerdict{Status: "unknown"}, false},
		{depVerdict{Status: "queued", Verdict: VerdictMalicious}, false},
		{depVerdict{}, false},
	}
	for _, c := range cases {
		require.Equal(t, c.want, isPending(&c.v), "%+v", c.v)
	}
}

func TestAnalyzeDepsWait(t *testing.T) {
	tests := []struct {
		name        string
		deps        []scan.ChangedDep
		wait        bool
		timeout     time.Duration
		answer      func(call int, p models.EndpointsBatchQueryDependencyPackage) map[string]any
		wantBatches [][]string
		wantErrs    []string
		wantVerdict []Verdict
	}{
		{
			name: "without --wait a queued analysis is looked up once",
			deps: []scan.ChangedDep{dep("a")},
			answer: func(int, models.EndpointsBatchQueryDependencyPackage) map[string]any {
				return map[string]any{"analysisStatus": "queued"}
			},
			wantBatches: [][]string{{"a"}},
			wantErrs:    []string{""},
			wantVerdict: []Verdict{""},
		},
		{
			name:    "--wait looks up again only the versions still being analysed",
			deps:    []scan.ChangedDep{dep("a"), dep("b"), dep("c")},
			wait:    true,
			timeout: 5 * time.Second,
			answer: func(call int, p models.EndpointsBatchQueryDependencyPackage) map[string]any {
				switch {
				case p.Name == "a":
					return completeBenign(call, p)
				case p.Name == "b":
					return map[string]any{"analysisStatus": "unknown", "found": false}
				case call < 3:
					return map[string]any{"analysisStatus": "tier2_running"}
				default:
					return map[string]any{"analysisStatus": "complete", "malwareVerdict": "confirmed_malicious", "isMalicious": true}
				}
			},
			wantBatches: [][]string{{"a", "b", "c"}, {"c"}, {"c"}},
			wantErrs:    []string{"", "", ""},
			wantVerdict: []Verdict{VerdictBenign, "", VerdictMalicious},
		},
		{
			name:    "--wait ends at the timeout",
			deps:    []scan.ChangedDep{dep("a")},
			wait:    true,
			timeout: 20 * time.Millisecond,
			answer: func(int, models.EndpointsBatchQueryDependencyPackage) map[string]any {
				return map[string]any{"analysisStatus": "queued"}
			},
			wantErrs:    []string{`analysis still "queued" after 20ms wait timeout`},
			wantVerdict: []Verdict{""},
		},
		{
			name:        "a manifest range with no single version is not sent",
			deps:        []scan.ChangedDep{{Ecosystem: manifest.EcosystemNPM, Name: "x", Kind: scan.KindAdded, File: "package.json"}, dep("b")},
			answer:      completeBenign,
			wantBatches: [][]string{{"b"}},
			wantErrs:    []string{errNoSingleVersion, ""},
			wantVerdict: []Verdict{"", VerdictBenign},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bs, srv := newBatchServer(t, tt.answer)
			client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
			opts := depsAnalyzeOpts{Wait: tt.wait, WaitInterval: time.Millisecond, WaitTimeout: tt.timeout}

			got := analyzeDeps(context.Background(), client, ci.NewLocal(), tt.deps, opts, io.Discard)

			errs := make([]string, len(got))
			verdicts := make([]Verdict, len(got))
			for i, a := range got {
				errs[i] = a.Err
				if a.Resp != nil {
					verdicts[i] = a.Resp.Verdict
				}
			}
			require.Equal(t, tt.wantErrs, errs)
			require.Equal(t, tt.wantVerdict, verdicts)
			if tt.wantBatches != nil {
				require.Equal(t, tt.wantBatches, bs.batches)
			}
		})
	}
}

func TestAnalyzeDepsSplitsLargeChangesIntoBatches(t *testing.T) {
	deps := make([]scan.ChangedDep, batchQueryCap+1)
	for i := range deps {
		deps[i] = dep(fmt.Sprintf("p%d", i))
	}
	bs, srv := newBatchServer(t, completeBenign)
	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}

	got := analyzeDeps(context.Background(), client, ci.NewLocal(), deps, depsAnalyzeOpts{}, io.Discard)

	require.NoError(t, depsGateResult(got, "malicious"))
	require.Len(t, bs.batches, 2)
	require.Len(t, bs.batches[0], batchQueryCap)
	require.Equal(t, []string{fmt.Sprintf("p%d", batchQueryCap)}, bs.batches[1])
}

func TestAnalyzeDepsRefusesAnAnswerItCannotMatch(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{
			name: "an HTTP error",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"boom"}`))
			},
			wantErr: "scpm 500",
		},
		{
			name: "fewer results than packages",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"results":[{"ecosystem":"npm","name":"a","version":"1.0.0","analysisStatus":"complete","malwareVerdict":"benign"}]}`))
			},
			wantErr: "returned 1 results for 2 packages",
		},
		{
			name: "a result for another package",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"results":[` +
					`{"ecosystem":"npm","name":"b","version":"1.0.0","analysisStatus":"complete","malwareVerdict":"benign"},` +
					`{"ecosystem":"npm","name":"a","version":"1.0.0","analysisStatus":"complete","malwareVerdict":"benign"}]}`))
			},
			wantErr: "answered for another package",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}

			got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("a"), dep("b")}, depsAnalyzeOpts{}, io.Discard)

			for _, a := range got {
				require.Nil(t, a.Resp)
				require.Contains(t, a.Err, tt.wantErr)
			}
			assertExitCode(t, depsGateResult(got, "malicious"), exitTransientFailure)
		})
	}
}
