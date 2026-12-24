package cmd

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

// installRecorder answers every request with 200 and {}, or with a redirect
// for a URL in redirects, and records the Authorization that each URL got.
type installRecorder struct {
	redirects map[string]string
	mu        sync.Mutex
	auth      map[string]string
}

func (r *installRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	target := req.URL.Scheme + "://" + req.URL.Host + req.URL.Path
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auth[target] = req.Header.Get("Authorization")
	if location, ok := r.redirects[target]; ok {
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {location}}, Body: http.NoBody, Request: req}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

func (r *installRecorder) client(host string) *api.Client {
	c := api.NewClient(host, "secret", nil)
	c.HTTPClient.Transport = r
	return c
}

func TestCommandsSendTheTokenToASelfHostedInstall(t *testing.T) {
	usage := func(args ...string) func(*testing.T, *api.Client) error {
		return func(t *testing.T, c *api.Client) error {
			original := usageClientFactory
			t.Cleanup(func() { usageClientFactory = original })
			usageClientFactory = func(context.Context) (*api.Client, error) { return c, nil }
			cmd := newUsageCmd()
			attachOutputFlag(cmd)
			cmd.SetOut(io.Discard)
			cmd.SetArgs(args)
			return cmd.ExecuteContext(t.Context())
		}
	}
	tests := []struct {
		name  string
		run   func(*testing.T, *api.Client) error
		paths []string
	}{
		{name: "usage", run: usage(), paths: []string{"/admin/ai-limits/me"}},
		{name: "usage defaults", run: usage("defaults"), paths: []string{"/admin/settings/ai-limits/defaults"}},
		{name: "usage users", run: usage("users"), paths: []string{"/admin/settings/ai-limits/users"}},
		{
			name: "Git firewall events",
			run: func(t *testing.T, c *api.Client) error {
				return runGitEvents(t.Context(), io.Discard, c, 20, "", true)
			},
			paths: []string{"/admin/git-firewall/events"},
		},
		{
			name: "Git and package firewall overrides in chat",
			run: func(t *testing.T, c *api.Client) error {
				remoteOverridesSummary(t.Context(), func(context.Context) (*api.Client, error) { return c, nil })
				return nil
			},
			paths: []string{"/admin/git-firewall/events", "/pkgfirewall/overrides"},
		},
		{
			name: "code ownership",
			run: func(t *testing.T, c *api.Client) error {
				_, err := doCmdAPIGet(t.Context(), c, "/admin/code-ownership", url.Values{"repositoryId": {"17"}})
				return err
			},
			paths: []string{"/admin/code-ownership"},
		},
		{
			name: "repository context",
			run: func(t *testing.T, c *api.Client) error {
				fetchContextHookRecipe(t.Context(), c, "17")
				return nil
			},
			paths: []string{"/context/repositories/17/execution-recipes"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			install := &installRecorder{auth: map[string]string{}}

			err := tt.run(t, install.client("nullify.example.com/api"))

			require.ErrorIs(t, err, nil)
			for _, path := range tt.paths {
				require.Equal(t, "Bearer secret", install.auth["https://nullify.example.com/api"+path], path)
			}
		})
	}
}

func TestDoCmdAPIGetSendsNoTokenAfterARedirect(t *testing.T) {
	const first = "https://nullify.example.com/api/admin/x"
	for name, location := range map[string]string{
		"another host":               "https://evil.example.com/api/admin/x",
		"subdomain":                  "https://evil.nullify.example.com/api/admin/x",
		"same host, same API path":   "https://nullify.example.com/api/landing",
		"same host, outside the API": "https://nullify.example.com/landing",
		"another port":               "https://nullify.example.com:8443/api/landing",
		"http":                       "http://nullify.example.com/api/landing",
	} {
		t.Run(name, func(t *testing.T) {
			install := &installRecorder{auth: map[string]string{}, redirects: map[string]string{first: location}}

			_, err := doCmdAPIGet(t.Context(), install.client("nullify.example.com/api"), "/admin/x", nil)

			require.ErrorIs(t, err, nil)
			require.Equal(t, map[string]string{first: "Bearer secret", location: ""}, install.auth)
		})
	}
}
