package gitfirewall

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestGitPolicy(t *testing.T) {
	p := offPolicy()
	p.Revision = 7
	p.Destination, p.Owners = Block, "github.com/acme"
	p.Author, p.Domains = Monitor, "company.example, example.org"
	raw, err := json.Marshal(map[string]any{"revision": 7, "policy": p, "updatedAt": "2025-01-01T00:00:00Z", "updatedBy": "admin"})
	require.NoError(t, err)
	decoded, err := decodePolicy(raw)
	require.NoError(t, err)
	require.Equal(t, p, decoded)
	for _, replacement := range [][2]string{
		{`"revision":7`, `"revision":7,"revision":0`},
		{`"version":1`, `"version":1,"version":1`},
		{`"version":1`, `"version":2`}, {`"revision":7`, `"revision":-1`},
		{`"off"`, `"disabled"`}, {`"secrets":"off"`, `"future":"off"`},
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
	require.Equal(t, offPolicy(), got)
	for range 2 {
		_, err := FetchPolicy(t.Context(), client)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive detail")
	}
	require.Equal(t, int32(3), requests.Load())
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
