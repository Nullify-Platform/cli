package commands

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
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
		return analyzedDep{Dep: dep(name), Resp: &scpmAnalyzeResponse{JobID: "j-" + name, Status: status, Verdict: verdict}}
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
		{"every dependency benign", "malicious", []analyzedDep{answered("a", "completed", VerdictBenign)}, 0},
		{"a malicious dependency", "malicious", []analyzedDep{answered("a", "completed", VerdictMalicious)}, exitMaliciousFound},
		{"a suspicious dependency at a suspicious gate", "suspicious", []analyzedDep{answered("a", "completed", VerdictSuspicious)}, exitSuspiciousFound},
		{"an unrecognised verdict fails closed", "malicious", []analyzedDep{answered("a", "completed", "brand_new_label")}, exitMaliciousFound},
		{"a completed job without a verdict is incomplete", "malicious", []analyzedDep{answered("a", "completed", "")}, exitTransientFailure},
		{"a failed job is incomplete", "malicious", []analyzedDep{answered("a", "failed", "")}, exitTransientFailure},
		{"a timed out job is incomplete", "malicious", []analyzedDep{answered("a", "timed_out", "")}, exitTransientFailure},
		{"a queued job without --wait is incomplete", "malicious", []analyzedDep{answered("a", "queued", "")}, exitTransientFailure},
		{"an inconclusive verdict is incomplete", "malicious", []analyzedDep{answered("a", "completed", VerdictInconclusive)}, exitTransientFailure},
		{"a request that failed is incomplete", "malicious", []analyzedDep{failed("a")}, exitTransientFailure},
		{"a verdict below the gate does not hide an incomplete one", "malicious", []analyzedDep{answered("a", "completed", VerdictSuspicious), answered("b", "completed", "")}, exitTransientFailure},
		{"a malicious verdict outranks an incomplete one", "malicious", []analyzedDep{answered("a", "completed", ""), answered("b", "completed", VerdictMalicious)}, exitMaliciousFound},
		{"--fail-on none never fails", "none", []analyzedDep{answered("a", "completed", ""), answered("b", "completed", VerdictMalicious)}, 0},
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

func TestAnalyzeDep_WaitKeepsPollingACachedJobThatIsStillRunning(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			_, _ = w.Write([]byte(`{"jobId":"j1","status":"queued","cacheHit":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"completed","cacheHit":true,"verdict":"benign"}`))
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	opts := depsAnalyzeOpts{Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 5 * time.Second}
	got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("x")}, opts, io.Discard)

	require.Empty(t, got[0].Err)
	require.Equal(t, VerdictBenign, got[0].Resp.Verdict)
	require.Equal(t, int32(3), calls.Load())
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

func TestBuildIdempotencyKey(t *testing.T) {
	d := dep("lodash")
	cases := []struct {
		name    string
		seed    string
		envSeed string
		want    string
	}{
		{"no seed sends no key, so scpm keys the job by tenant", "", "", ""},
		{"an explicit seed wins", "myseed", "envseed", "myseed|npm|lodash|1.0.0"},
		{"the environment seed is used without a flag", "", "envseed", "envseed|npm|lodash|1.0.0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("NULLIFY_IDEMPOTENCY_SEED", c.envSeed)
			clearLocalEnv(t)

			require.Equal(t, c.want, buildIdempotencyKey(c.seed, d))
		})
	}
}

func TestPostSCPMAnalyzeOmitsAnEmptyIdempotencyKey(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"queued"}`))
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	_, err := postSCPMAnalyze(context.Background(), client, ci.NewLocal(), scpmAnalyzeRequest{Ecosystem: manifest.EcosystemNPM, Name: "x", Version: "1.0.0"})

	require.NoError(t, err)
	require.NotContains(t, body, "idempotencyKey")
}

func clearLocalEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "BITBUCKET_BUILD_NUMBER", "JENKINS_URL", "TF_BUILD", "BUILD_ID", "PROJECT_ID", "CODEBUILD_BUILD_ID"} {
		t.Setenv(k, "")
	}
}

func TestRenderResults_AlignmentWithFailure(t *testing.T) {
	// A middle failure must not shift verdicts onto the wrong dep — the
	// JSON path encodes one entry per dep with its own outcome.
	analyzed := []analyzedDep{
		{Dep: dep("a"), Resp: &scpmAnalyzeResponse{JobID: "j1", Verdict: VerdictBenign}},
		{Dep: dep("b"), Err: "scpm 500"},
		{Dep: dep("c"), Resp: &scpmAnalyzeResponse{JobID: "j3", Verdict: VerdictMalicious}},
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

func TestIsTerminal(t *testing.T) {
	cases := []struct {
		resp scpmAnalyzeResponse
		want bool
	}{
		{scpmAnalyzeResponse{CacheHit: true, Status: "completed"}, true},
		{scpmAnalyzeResponse{CacheHit: true, Status: "queued"}, false},
		{scpmAnalyzeResponse{CacheHit: true, Status: "running"}, false},
		{scpmAnalyzeResponse{Verdict: VerdictBenign}, true},
		{scpmAnalyzeResponse{Status: "completed"}, true},
		{scpmAnalyzeResponse{Status: "FAILED"}, true},
		{scpmAnalyzeResponse{Status: "timed_out"}, true},
		{scpmAnalyzeResponse{Status: "cancelled"}, true},
		{scpmAnalyzeResponse{Status: "queued"}, false},
		{scpmAnalyzeResponse{Status: "running"}, false},
		{scpmAnalyzeResponse{}, false},
	}
	for _, c := range cases {
		if got := isTerminal(&c.resp); got != c.want {
			t.Errorf("isTerminal(%+v) = %v, want %v", c.resp, got, c.want)
		}
	}
}

func TestAnalyzeDep_CacheHitNoWait(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"completed","cacheHit":true,"verdict":"benign"}`))
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("x")}, depsAnalyzeOpts{}, io.Discard)
	require.Empty(t, got[0].Err)
	require.Equal(t, VerdictBenign, got[0].Resp.Verdict)
}

func TestAnalyzeDep_WaitPollsUntilTerminal(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n < 3 {
			_, _ = w.Write([]byte(`{"jobId":"j1","status":"running"}`))
			return
		}
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"completed","verdict":"confirmed_malicious"}`))
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	opts := depsAnalyzeOpts{Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 5 * time.Second}
	got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("x")}, opts, io.Discard)
	require.Empty(t, got[0].Err)
	require.Equal(t, VerdictMalicious, got[0].Resp.Verdict)
	if calls.Load() < 3 {
		t.Errorf("expected >=3 polls, got %d", calls.Load())
	}
}

func TestAnalyzeDep_WaitTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"running"}`))
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	opts := depsAnalyzeOpts{Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 20 * time.Millisecond}
	got := analyzeDeps(context.Background(), client, ci.NewLocal(), []scan.ChangedDep{dep("x")}, opts, io.Discard)
	require.Nil(t, got[0].Resp)
	require.Contains(t, got[0].Err, "wait timeout")
}

func TestAnalyzeDepsPollsEveryJobUnderOneTimeout(t *testing.T) {
	tests := []struct {
		name      string
		deps      []scan.ChangedDep
		doneAfter map[string]int32
		timeout   time.Duration
		wantOrder []string
		wantErrs  []string
	}{
		{
			name:      "jobs are polled together, not one after another",
			deps:      []scan.ChangedDep{dep("a"), dep("b"), dep("c")},
			doneAfter: map[string]int32{"a": 3, "b": 3, "c": 3},
			timeout:   5 * time.Second,
			wantOrder: []string{"a", "b", "c", "a", "b", "c", "a", "b", "c"},
			wantErrs:  []string{"", "", ""},
		},
		{
			name:      "a finished job is not polled again",
			deps:      []scan.ChangedDep{dep("a"), dep("b")},
			doneAfter: map[string]int32{"a": 1, "b": 3},
			timeout:   5 * time.Second,
			wantOrder: []string{"a", "b", "b", "b"},
			wantErrs:  []string{"", ""},
		},
		{
			name:      "a manifest range with no single version is not sent",
			deps:      []scan.ChangedDep{{Ecosystem: manifest.EcosystemNPM, Name: "x", Kind: scan.KindAdded, File: "package.json"}, dep("b")},
			doneAfter: map[string]int32{"b": 1},
			timeout:   5 * time.Second,
			wantOrder: []string{"b"},
			wantErrs:  []string{errNoSingleVersion, ""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var order []string
			calls := map[string]int32{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req scpmAnalyzeRequest
				require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				mu.Lock()
				order = append(order, req.Name)
				calls[req.Name]++
				done := calls[req.Name] >= tt.doneAfter[req.Name]
				mu.Unlock()
				status := map[bool]string{true: `{"jobId":"j","status":"completed","verdict":"benign"}`, false: `{"jobId":"j","status":"queued"}`}[done]
				_, _ = w.Write([]byte(status))
			}))
			defer srv.Close()

			client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
			opts := depsAnalyzeOpts{Wait: true, WaitInterval: time.Millisecond, WaitTimeout: tt.timeout}
			got := analyzeDeps(context.Background(), client, ci.NewLocal(), tt.deps, opts, io.Discard)

			errs := make([]string, len(got))
			for i, a := range got {
				errs[i] = a.Err
			}
			require.Equal(t, tt.wantErrs, errs)
			require.Equal(t, tt.wantOrder, order)
		})
	}
}

func TestPostSCPMAnalyze_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	if _, err := postSCPMAnalyze(context.Background(), client, ci.NewLocal(), scpmAnalyzeRequest{Name: "x"}); err == nil {
		t.Fatal("expected error on 500")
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

func TestPostSCPMAnalyzeSendsTheClientDefaultParams(t *testing.T) {
	tests := []struct {
		name      string
		params    map[string]string
		wantQuery string
	}{
		{"an org query", map[string]string{"githubOwnerId": "42"}, "githubOwnerId=42"},
		{"several org parameters", map[string]string{"azureOrganizationId": "org", "installationId": "i1"}, "azureOrganizationId=org&installationId=i1"},
		{"no parameters", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath, gotQuery string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
				_, _ = w.Write([]byte(`{"jobId":"j1","status":"queued"}`))
			}))
			defer srv.Close()

			client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client(), DefaultParams: tt.params}
			_, err := postSCPMAnalyze(context.Background(), client, ci.NewLocal(), scpmAnalyzeRequest{Name: "x"})

			require.NoError(t, err)
			require.Equal(t, "/scpm/dependencies/analyze", gotPath)
			require.Equal(t, tt.wantQuery, gotQuery)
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
