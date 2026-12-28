package gitfirewall

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/firewallcache"
	"github.com/stretchr/testify/require"
)

func TestGitPolicy(t *testing.T) {
	p := offPolicy()
	p.Revision = 7
	p.Destination, p.Owners = Block, "github.com/acme"
	p.Author, p.Domains = Audit, "company.example, example.org"
	p.OverrideNotifySecurity = true
	raw, err := json.Marshal(map[string]any{"revision": 7, "policy": p, "updatedAt": "2025-01-01T00:00:00Z", "updatedBy": "admin"})
	require.NoError(t, err)
	decoded, err := decodePolicy(raw)
	require.NoError(t, err)
	require.Equal(t, p.withRequiredBlocks(), decoded)
	for _, replacement := range [][2]string{
		{`"revision":7`, `"revision":7,"revision":0`},
		{`"version":1`, `"version":1,"version":1`},
		{`"version":1`, `"version":2`}, {`"revision":7`, `"revision":-1`},
		{`"off"`, `"disabled"`}, {`"off"`, `"monitor"`}, {`"secrets":"off"`, `"future":"off"`},
		{`"github.com/acme"`, `""`}, {"company.example", "*.example"},
		{"github.com/acme", "github.com/../evil"}, {"git-firewall-policy", "git-firewall-draft"},
	} {
		_, err := decodePolicy([]byte(strings.Replace(string(raw), replacement[0], replacement[1], 1)))
		require.ErrorIs(t, err, errPolicy)
	}
	_, err = decodePolicy(append(raw, raw...))
	require.ErrorIs(t, err, errPolicy)
}

func TestGitPolicyFetch(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		if r.Method != "GET" || r.URL.Path != "/admin/git-firewall/policy" || r.URL.Query().Get("githubOwnerId") != "123" || r.Header.Get("Authorization") != "Bearer sample" {
			t.Error("missing tenant or credential binding")
		}
		if n == 2 {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		if n == 3 {
			http.Error(w, "sensitive detail", http.StatusForbidden)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"revision": 0, "policy": offPolicy()}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	client := api.NewClient(strings.TrimPrefix(server.URL, "https://")+"/", "sample", map[string]string{"githubOwnerId": "123"}, api.WithHTTPClient(server.Client()))
	got, err := FetchPolicy(t.Context(), client)
	require.NoError(t, err)
	want := offPolicy().withRequiredBlocks()
	want.OverrideNotifySecurity = true
	require.Equal(t, want, got)
	for range 2 {
		_, err := FetchPolicy(t.Context(), client)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive detail")
	}
	require.Equal(t, int32(3), requests.Load())
}

func TestGitPolicyFetchUnavailable(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
		unavailable bool
	}{
		{"service router missing route", http.StatusNotFound, "text/plain; charset=utf-8", "404 page not found\n", true},
		{"gateway missing route", http.StatusNotFound, "application/json", `{"message":"Not Found"}`, true},
		{"handler not found", http.StatusNotFound, "application/json", `{"error":"policy not found"}`, false},
		{"unauthorized", http.StatusUnauthorized, "application/json", `{"message":"Unauthorized"}`, false},
		{"forbidden", http.StatusForbidden, "application/json", `{"message":"Forbidden"}`, false},
		{"server failure", http.StatusInternalServerError, "text/plain", "404 page not found", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			client := api.NewClient(strings.TrimPrefix(server.URL, "https://")+"/", "sample", nil, api.WithHTTPClient(server.Client()))

			_, err := FetchPolicy(t.Context(), client)
			require.Error(t, err)
			require.Equal(t, tt.unavailable, errors.Is(err, ErrUnavailable))
			if tt.status == http.StatusForbidden {
				require.ErrorContains(t, err, "firewall subscription")
			}
			if !tt.unavailable {
				require.Contains(t, err.Error(), "Check your sign-in and workspace access")
			}
		})
	}

	server := httptest.NewTLSServer(http.NotFoundHandler())
	client := api.NewClient(strings.TrimPrefix(server.URL, "https://")+"/", "sample", nil, api.WithHTTPClient(server.Client()))
	server.Close()
	_, err := FetchPolicy(t.Context(), client)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrUnavailable)
}

func TestGitDestination(t *testing.T) {
	for raw, want := range map[string]string{
		"git@github.com:Acme/One.git":                  "github.com/acme/one",
		"ssh://git@github.com/Acme/Two.git":            "github.com/acme/two",
		"https://gitlab.com/team/child/repo.git":       "gitlab.com/team/child/repo",
		"https://dev.azure.com/team/project/_git/repo": "dev.azure.com/team/project/repo",
		"git@ssh.dev.azure.com:v3/team/project/repo":   "dev.azure.com/team/project/repo",
	} {
		require.Equal(t, want, Repository(raw))
		require.True(t, approved(want, "github.com/ACME,gitlab.com/team/child,dev.azure.com/team/project"))
	}
	for _, raw := range []string{
		"git://github.com/acme/name", "http://github.com/acme/name", "https://github.com:8443/acme/name",
		"https://github.com@evil.example/acme/name", "https://token@github.com/acme/name",
		"https://github.com/acme/../evil/repo", "https://github.com/acme/repo?next=x",
		"git@github.com:acme/a/b", "git@github.com:acme/%2e%2e", "/tmp/example",
	} {
		require.Empty(t, Repository(raw))
	}
	require.False(t, approved("github.com/acme-fork/repo", "github.com/acme"))
	require.False(t, approved("gitlab.com/team/child/repo", "gitlab.com/team"))
	require.False(t, approved("github.com.evil.example/acme/repo", "github.com/acme"))
	require.True(t, employee("user@EXAMPLE.org", "example.org"))
	require.False(t, employee("user@external.example.org", "example.org"))
}

func TestGitPolicyForwardCompatibleUnknownFields(t *testing.T) {
	raw := []byte(`{"revision":4,"policy":{"version":1,"kind":"git-firewall-policy","owners":"","domains":"","destination":"off","signatures":"off","author":"off","committer":"off","protectedRefs":"off","secrets":"block","dependencies":"off","packages":"off","integrity":"off","automation":"off","incomplete":"off","futureRule":"block","nestedMeta":{"enabled":true}}}`)
	decoded, err := decodePolicy(raw)
	require.NoError(t, err)
	require.Equal(t, int64(4), decoded.Revision)
	require.Equal(t, Block, decoded.Secrets)
}

func TestGitPolicyCache(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "")

	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		p := offPolicy()
		p.Secrets = Block
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": n, "policy": p})
	}))
	defer srv.Close()

	c1 := api.NewClient(strings.TrimPrefix(srv.URL, "https://")+"/", "tok", map[string]string{"githubOwnerId": "111"}, api.WithHTTPClient(srv.Client()))
	c2 := api.NewClient(strings.TrimPrefix(srv.URL, "https://")+"/", "tok", map[string]string{"githubOwnerId": "222"}, api.WithHTTPClient(srv.Client()))

	// First fetch misses cache and writes 0600 cache file.
	got1, err := FetchPolicyCached(t.Context(), c1)
	require.NoError(t, err)
	require.Equal(t, int64(1), got1.Revision)
	require.Equal(t, int32(1), requests.Load())

	// Second fetch for same tenant hits cache without a network request.
	got2, err := FetchPolicyCached(t.Context(), c1)
	require.NoError(t, err)
	require.Equal(t, int64(1), got2.Revision)
	require.Equal(t, int32(1), requests.Load())

	// Cache file has mode 0600.
	cachePath, err := firewallcache.Path("git", c1)
	require.NoError(t, err)
	info, err := os.Stat(cachePath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Different tenant uses a separate cache key.
	gotOther, err := FetchPolicyCached(t.Context(), c2)
	require.NoError(t, err)
	require.Equal(t, int64(2), gotOther.Revision)
	require.Equal(t, int32(2), requests.Load())

	// WithNoCache bypasses cache.
	gotFresh, err := FetchPolicyCached(WithNoCache(t.Context()), c1)
	require.NoError(t, err)
	require.Equal(t, int64(3), gotFresh.Revision)
	require.Equal(t, int32(3), requests.Load())

	// NULLIFY_FIREWALL_NO_CACHE=1 bypasses cache.
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "1")
	gotEnvFresh, err := FetchPolicyCached(t.Context(), c1)
	require.NoError(t, err)
	require.Equal(t, int64(4), gotEnvFresh.Revision)
	require.Equal(t, int32(4), requests.Load())
}

func TestRequiredGitBlocksSurviveLegacyPolicyAndCache(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "")
	c := api.NewClient("example.invalid/", "tok", map[string]string{"githubOwnerId": "111"})
	path, err := firewallcache.Path("git", c)
	require.NoError(t, err)
	for _, mode := range []Mode{Off, Audit, Warn, BlockWithOverride, Block} {
		p := offPolicy()
		p.Secrets, p.Incomplete, p.Integrity = mode, mode, BlockWithOverride
		p.OverrideNotifySecurity = true
		entry := cachedPolicy{Revision: 0, Policy: p}
		raw, err := json.Marshal(entry)
		require.NoError(t, err)
		decoded, err := decodePolicy(raw)
		require.NoError(t, err)
		firewallcache.Write(path, "git", entry, time.Now())
		cached, err := FetchPolicyCached(t.Context(), c)
		require.NoError(t, err)
		require.Equal(t, decoded, cached)
		require.Equal(t, Block, cached.Secrets)
		require.Equal(t, Block, cached.Incomplete)
		require.Equal(t, Block, cached.Integrity)
	}
}
