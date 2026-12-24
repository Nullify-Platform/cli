package cmd

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

// ciPlatformEnvs are the env vars that identify a CI platform or name the
// repository it builds. Tests clear them so the CI that runs the tests
// cannot change what a command detects.
var ciPlatformEnvs = []string{
	"GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI", "BITBUCKET_BUILD_NUMBER",
	"JENKINS_URL", "TF_BUILD", "BUILD_ID", "PROJECT_ID", "CODEBUILD_BUILD_ID",
	"GITHUB_REPOSITORY_ID", "CI_PROJECT_ID", "BITBUCKET_REPO_UUID",
	"BUILD_REPOSITORY_ID", "BUILD_REPOSITORY_PROVIDER",
}

// useCIEnv points the CLI at a synthetic tenant with an API token, so a CI
// command resolves its auth without a login or a router. It also clears
// every CI platform variable.
func useCIEnv(t *testing.T) {
	t.Helper()
	for _, name := range ciPlatformEnvs {
		t.Setenv(name, "")
	}
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
	t.Setenv("NULLIFY_TOKEN", "synthetic")
	originalHost, originalToken, originalGithub := host, nullifyToken, githubToken
	host, nullifyToken, githubToken = "acme.nullify.ai", "synthetic", ""
	t.Cleanup(func() {
		host, nullifyToken, githubToken = originalHost, originalToken, originalGithub
	})
}

// fakeScannerAPI records every request for findings that a CI command sends,
// and answers each request with a status and a body.
type fakeScannerAPI struct {
	mu       sync.Mutex
	received []string
	// scans answers GET /admin/assessments/scan-coverage. When it is nil, each scanner finished a scan of each
	// repository of the last repository list.
	scans        func(*http.Request) (int, string)
	repositories string
}

// scanCoverage answers a request for the scan coverage.
func (a *fakeScannerAPI) scanCoverage(r *http.Request) (int, string) {
	if a.scans != nil {
		return a.scans(r)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return http.StatusOK, strings.ReplaceAll(a.repositories, `"repositoryId":`, `"lastScanAt":"2026-01-02T03:04:05Z","repositoryId":`)
}

// monitoredRepositories answers GET /admin/repositories with a scanned repository for each ID the request names.
func monitoredRepositories(r *http.Request) (int, string) {
	var rows []string
	for _, id := range r.URL.Query()["ids"] {
		rows = append(rows, `{"owner":"acme","repository":"app","repositoryId":"`+id+`","isEnrolled":true,"timestamp":"2026-01-02T03:04:05Z",`+
			`"scanScope":{"code":{"inScope":true},"secrets":{"inScope":true}}}`)
	}
	return http.StatusOK, `{"repositories":[` + strings.Join(rows, ",") + `]}`
}

// serveScannerAPI answers the finding routes with respond and reports every repository as monitored.
func serveScannerAPI(t *testing.T, respond func(*http.Request) (int, string)) *fakeScannerAPI {
	t.Helper()
	return serveAPI(t, monitoredRepositories, respond)
}

// serveAPI answers GET /admin/repositories with repositories and every other route with respond.
func serveAPI(t *testing.T, repositories, respond func(*http.Request) (int, string)) *fakeScannerAPI {
	t.Helper()
	api := &fakeScannerAPI{}
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		answer := respond
		if r.URL.Path == "/admin/repositories" {
			answer = repositories
		}
		if r.URL.Path == "/admin/assessments/scan-coverage" {
			answer = api.scanCoverage
		}
		if !strings.HasPrefix(r.URL.Path, "/admin/") {
			api.mu.Lock()
			api.received = append(api.received, r.URL.RequestURI())
			api.mu.Unlock()
		}
		status, body := answer(r)
		if r.URL.Path == "/admin/repositories" {
			api.mu.Lock()
			api.repositories = body
			api.mu.Unlock()
		}
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})
	return api
}

// requests returns the recorded request URIs in sorted order.
func (a *fakeScannerAPI) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	sorted := slices.Clone(a.received)
	slices.Sort(sorted)
	return sorted
}

// emptyFindings answers every scanner route with an empty page.
func emptyFindings(*http.Request) (int, string) {
	return http.StatusOK, `{"findings":[],"numItems":0}`
}

// runCI runs a CI command with the given flags set, from a clean flag state,
// and returns what it printed to stdout.
func runCI(t *testing.T, c *cobra.Command, flags map[string]string) (string, error) {
	t.Helper()
	resetFlags(t, c)
	t.Cleanup(func() { resetFlags(t, c) })
	for name, value := range flags {
		require.NoError(t, c.Flags().Set(name, value))
	}
	c.SetContext(context.Background())

	var err error
	out := captureStdout(t, func() { err = c.RunE(c, nil) })
	return out, err
}

func resetFlags(t *testing.T, c *cobra.Command) {
	t.Helper()
	c.Flags().VisitAll(func(f *pflag.Flag) {
		require.NoError(t, f.Value.Set(f.DefValue))
		f.Changed = false
	})
}

// captureStderr returns what run wrote to stderr.
func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	run()
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}
