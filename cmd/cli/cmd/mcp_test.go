package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/mcp"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// fakeNullify stands in for the router and the acme tenant at the transport
// level, so the real auth, refresh and client code run unchanged.
type fakeNullify struct {
	mu            sync.Mutex
	live          string // the access token the tenant accepts
	refreshes     []string
	apiCalls      []string
	lists         int
	installations string
	listStatus    int
	notHosted     string // an owner id the tenant refuses as not hosted there
}

func (f *fakeNullify) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(status int, body string, header http.Header) (*http.Response, error) {
		if header == nil {
			header = http.Header{}
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}

	switch {
	case r.URL.Host == "api.nullify.ai" && r.URL.Path == "/auth/refresh_token":
		f.refreshes = append(f.refreshes, r.URL.Host)
		f.live = "refreshed-token"
		h := http.Header{}
		h.Add("Set-Cookie", "access_token=refreshed-token; Max-Age=3600; Path=/; Secure; HttpOnly")
		return reply(200, `{"expiresIn":3600}`, h)
	case r.URL.Host == "api.nullify.ai" && r.URL.Path == "/admin/installations":
		f.lists++
		if f.listStatus != 0 {
			return reply(f.listStatus, `{}`, nil)
		}
		if r.Header.Get("Authorization") != "Bearer "+f.live {
			return reply(401, `{"message":"Unauthorized"}`, nil)
		}
		if f.installations != "" {
			return reply(200, f.installations, nil)
		}
		return reply(200, `{"installations": [
		  {"name": "acme-web", "provider": {"id": "GitHub", "github": {}}, "nullifyBaseUrl": "https://api.acme.nullify.ai",
		   "queryParameters": {"githubOwnerId": "1001001"}, "provisioningStatus": "ready"},
		  {"name": "acme-payments", "provider": {"id": "GitHub", "github": {}}, "nullifyBaseUrl": "https://api.acme.nullify.ai",
		   "queryParameters": {"githubOwnerId": "2002002"}, "provisioningStatus": "ready"},
		  {"name": "beta-org", "provider": {"id": "GitHub", "github": {}}, "nullifyBaseUrl": "https://api.beta.nullify.ai",
		   "queryParameters": {"githubOwnerId": "3003003"}, "provisioningStatus": "ready"}]}`, nil)
	case r.URL.Host == "api.acme.nullify.ai":
		f.apiCalls = append(f.apiCalls, r.Header.Get("Authorization")+" "+r.URL.Query().Get("githubOwnerId"))
		if r.Header.Get("Authorization") != "Bearer "+f.live {
			return reply(401, `{"message":"Unauthorized"}`, nil)
		}
		if id := r.URL.Query().Get("githubOwnerId"); id != "" && id == f.notHosted {
			return reply(403, `{"message":"Organization GitHub `+id+` is not hosted on this instance."}`, nil)
		}
		return reply(200, `{}`, nil)
	}
	return reply(404, "", nil)
}

func TestMCPServeOnARouterLogin(t *testing.T) {
	loginEnv(t)
	fake := &fakeNullify{live: "router-token"}
	old := http.DefaultTransport
	http.DefaultTransport = fake
	t.Cleanup(func() { http.DefaultTransport = old })

	ctx, err := logger.ConfigureDevelopmentLogger(context.Background(), "error")
	require.NoError(t, err)

	apiClient, toolSet, orgs, err := mcpServeConfig(ctx, "default")
	require.NoError(t, err, "serve starts with two orgs and no org chosen")
	s := mcp.NewServer(apiClient, toolSet, orgs, mcp.Defaults{})

	call := func(args map[string]any) string {
		msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "list_repositories", "arguments": args}})
		require.NoError(t, err)
		out, err := json.Marshal(s.HandleMessage(ctx, msg))
		require.NoError(t, err)
		return string(out)
	}

	out := call(nil)
	require.Contains(t, out, `"isError":true`, "two orgs and no org argument")
	require.Contains(t, out, "acme-payments")
	require.Contains(t, out, "pass the org argument")

	out = call(map[string]any{"org": "acme-payments"})
	require.NotContains(t, out, `"isError":true`, out)

	// The token stops being accepted mid-session, before its stored expiry:
	// the API call refreshes once, at the router, never the tenant, and
	// retries; the org list is still cached.
	fake.mu.Lock()
	fake.live = "only-a-refresh-gets-this"
	fake.mu.Unlock()
	out = call(map[string]any{"org": "acme-web"})
	require.NotContains(t, out, `"isError":true`, out)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.Equal(t, []string{"api.nullify.ai"}, fake.refreshes)
	require.Equal(t, []string{
		"Bearer router-token 2002002",
		"Bearer router-token 1001001",
		"Bearer refreshed-token 1001001",
	}, fake.apiCalls)

	creds, err := auth.LoadCredentials()
	require.NoError(t, err)
	require.Equal(t, "refreshed-token", creds["nullify.ai"].AccessToken, "the refreshed router login is saved")
}

// serve --org is the default for calls that name no org; a call's own org
// argument still wins.
func TestMCPServeOrgFlagIsTheDefault(t *testing.T) {
	loginEnv(t)
	fake := &fakeNullify{live: "router-token"}
	old := http.DefaultTransport
	http.DefaultTransport = fake
	t.Cleanup(func() { http.DefaultTransport = old })
	orgFlag = "acme-payments"

	ctx, err := logger.ConfigureDevelopmentLogger(context.Background(), "error")
	require.NoError(t, err)
	apiClient, toolSet, orgs, err := mcpServeConfig(ctx, "default")
	require.NoError(t, err)
	s := mcp.NewServer(apiClient, toolSet, orgs, mcp.Defaults{})

	for _, args := range []map[string]any{nil, {"org": "acme-web"}} {
		msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "list_repositories", "arguments": args}})
		require.NoError(t, err)
		out, err := json.Marshal(s.HandleMessage(ctx, msg))
		require.NoError(t, err)
		require.NotContains(t, string(out), `"isError":true`, string(out))
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.Equal(t, []string{"Bearer router-token 2002002", "Bearer router-token 1001001"}, fake.apiCalls)
}

func mcpCall(t *testing.T, ctx context.Context, s *server.MCPServer, args map[string]any) string {
	t.Helper()
	msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "list_repositories", "arguments": args}})
	require.NoError(t, err)
	out, err := json.Marshal(s.HandleMessage(ctx, msg))
	require.NoError(t, err)
	return string(out)
}

func startMCP(t *testing.T, fake *fakeNullify) (context.Context, *server.MCPServer) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = fake
	t.Cleanup(func() { http.DefaultTransport = old })
	ctx, err := logger.ConfigureDevelopmentLogger(context.Background(), "error")
	require.NoError(t, err)
	apiClient, toolSet, orgs, err := mcpServeConfig(ctx, "default")
	require.NoError(t, err)
	return ctx, mcp.NewServer(apiClient, toolSet, orgs, mcp.Defaults{})
}

// The default a server runs calls as is settled from what it started with:
// 'nullify org use' in a terminal while it runs does not move it, and every
// result names the org it ran as.
func TestMCPDefaultOrgIsFixedAtStart(t *testing.T) {
	loginEnv(t)
	require.NoError(t, auth.SelectOrg(testOrgA))
	fake := &fakeNullify{live: "router-token"}
	ctx, s := startMCP(t, fake)

	out := mcpCall(t, ctx, s, nil)
	require.Contains(t, out, "Organization: acme-web")

	require.NoError(t, auth.SelectOrg(testOrgB))
	out = mcpCall(t, ctx, s, nil)
	require.Contains(t, out, "Organization: acme-web", "a terminal org use moved a running server")
	out = mcpCall(t, ctx, s, map[string]any{"org": "acme-payments"})
	require.Contains(t, out, "Organization: acme-payments")

	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.Equal(t, []string{"Bearer router-token 1001001", "Bearer router-token 1001001", "Bearer router-token 2002002"}, fake.apiCalls)
}

// Twenty calls across both orgs at once, all rejected for an expired token:
// each keeps its own org, and the router refreshes once.
func TestMCPConcurrentCallsAcrossOrgsRefreshOnce(t *testing.T) {
	loginEnv(t)
	fake := &fakeNullify{live: "router-token"}
	ctx, s := startMCP(t, fake)
	require.NotContains(t, mcpCall(t, ctx, s, map[string]any{"org": "acme-web"}), `"isError":true`)

	fake.mu.Lock()
	fake.live = "only-a-refresh-gets-this"
	fake.apiCalls = nil
	fake.mu.Unlock()

	var wg sync.WaitGroup
	outs := make([]string, 20)
	for i := range outs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			org := []string{"acme-web", "acme-payments"}[i%2]
			msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": "list_repositories", "arguments": map[string]any{"org": org}}})
			out, err := json.Marshal(s.HandleMessage(ctx, msg))
			if err != nil {
				outs[i] = "marshal error: " + err.Error()
				return
			}
			outs[i] = string(out)
		}()
	}
	wg.Wait()

	for i, out := range outs {
		org := []string{"acme-web", "acme-payments"}[i%2]
		require.NotContains(t, out, `"isError":true`, out)
		require.Contains(t, out, "Organization: "+org)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.Equal(t, []string{"api.nullify.ai"}, fake.refreshes)
	for _, call := range fake.apiCalls {
		require.True(t, strings.HasSuffix(call, " 1001001") || strings.HasSuffix(call, " 2002002"), call)
	}
}

// A call the tenant refuses because the org is not hosted there is returned
// as is, not replayed, and the server's org list is fetched again so the
// next call sees where the org went. An org on another tenant is named with
// its host, and a name that is no org is refused.
func TestMCPNotHostedRefreshesTheOrgList(t *testing.T) {
	loginEnv(t)
	fake := &fakeNullify{live: "router-token", notHosted: "2002002"}
	ctx, s := startMCP(t, fake)

	require.NotContains(t, mcpCall(t, ctx, s, map[string]any{"org": "acme-web"}), `"isError":true`)
	require.NotContains(t, mcpCall(t, ctx, s, map[string]any{"org": "acme-web"}), `"isError":true`)
	fake.mu.Lock()
	lists := fake.lists
	fake.mu.Unlock()

	out := mcpCall(t, ctx, s, map[string]any{"org": "acme-payments"})
	require.Contains(t, out, "not hosted on this instance")
	fake.mu.Lock()
	calls := 0
	for _, c := range fake.apiCalls {
		if strings.HasSuffix(c, " 2002002") {
			calls++
		}
	}
	fake.mu.Unlock()
	require.Equal(t, 1, calls, "the refused call was replayed")

	require.NotContains(t, mcpCall(t, ctx, s, map[string]any{"org": "acme-web"}), `"isError":true`)
	fake.mu.Lock()
	require.Equal(t, lists+1, fake.lists, "the org list was not fetched again after the refusal")
	fake.mu.Unlock()

	out = mcpCall(t, ctx, s, map[string]any{"org": "beta-org"})
	require.Contains(t, out, `"isError":true`)
	require.Contains(t, out, "api.beta.nullify.ai")

	out = mcpCall(t, ctx, s, map[string]any{"org": "acme-wbe"})
	require.Contains(t, out, `"isError":true`)
	require.Contains(t, out, "not one of your organizations")
}

func mcpInstallations(t *testing.T, orgs ...auth.Org) string {
	t.Helper()
	installations := make([]map[string]any, 0, len(orgs))
	for _, org := range orgs {
		installations = append(installations, map[string]any{
			"name":               org.Name,
			"provider":           map[string]string{"id": org.Provider},
			"nullifyBaseUrl":     "https://" + org.Host,
			"queryParameters":    org.Query(),
			"provisioningStatus": org.Status,
		})
	}
	body, err := json.Marshal(map[string]any{"installations": installations})
	require.NoError(t, err)
	return string(body)
}

func TestMCPDefaultAvailabilityRefresh(t *testing.T) {
	moved := testOrgA
	moved.Host = "api.beta.nullify.ai"
	pending := testOrgA
	pending.Status = "pending"
	collision := testOrgA
	collision.Provider, collision.Key = "azure", "azureOrganizationId"

	for _, tt := range []struct {
		name string
		orgs []auth.Org
		want string
	}{
		{"moved", []auth.Org{moved, testOrgB}, "served by api.beta.nullify.ai"},
		{"removed", []auth.Org{testOrgB}, "no longer available"},
		{"pending", []auth.Org{pending, testOrgB}, "no longer available"},
		{
			"provider collision", []auth.Org{collision, testOrgB},
			"no longer available",
		},
	} {
		for _, expiry := range []bool{false, true} {
			name := tt.name + "/refusal"
			if expiry {
				name = tt.name + "/expiry"
			}
			t.Run(name, func(t *testing.T) {
				loginEnv(t)
				require.NoError(t, auth.SelectOrg(testOrgA))
				oldTTL := mcpOrgCacheTTL
				mcpOrgCacheTTL = time.Hour
				t.Cleanup(func() { mcpOrgCacheTTL = oldTTL })
				fake := &fakeNullify{live: "router-token"}
				ctx, s := startMCP(t, fake)

				out := mcpCall(t, ctx, s, nil)
				require.Contains(t, out, "Organization: acme-web")
				fake.mu.Lock()
				require.Equal(t, 1, fake.lists)
				fake.installations = mcpInstallations(t, tt.orgs...)
				fake.notHosted = testOrgA.ID
				fake.mu.Unlock()

				wantCalls := 1
				if expiry {
					mcpOrgCacheTTL = -time.Second
				} else {
					out = mcpCall(t, ctx, s, nil)
					require.Contains(t, out, "not hosted on this instance")
					wantCalls++
					fake.mu.Lock()
					require.Len(t, fake.apiCalls, wantCalls)
					require.Equal(t, 1, fake.lists)
					fake.mu.Unlock()
				}

				out = mcpCall(t, ctx, s, nil)
				require.Contains(t, out, `"isError":true`)
				require.Contains(t, out, tt.want)
				require.Contains(t, out, "acme-web")
				fake.mu.Lock()
				require.Len(t, fake.apiCalls, wantCalls)
				require.Equal(t, 2, fake.lists)
				fake.mu.Unlock()

				out = mcpCall(t, ctx, s,
					map[string]any{"org": "acme-payments"})
				require.Contains(t, out, "Organization: acme-payments")
				require.NotContains(t, out, `"isError":true`)

				fake.mu.Lock()
				fake.installations = mcpInstallations(t, testOrgA, testOrgB)
				fake.notHosted = ""
				fake.mu.Unlock()
				mcpOrgCacheTTL = -time.Second
				out = mcpCall(t, ctx, s, nil)
				require.Contains(t, out, "Organization: acme-web")
				require.NotContains(t, out, `"isError":true`)
			})
		}
	}
}

func TestMCPConcurrentDefaultAndExplicitOrgCalls(t *testing.T) {
	defer goleak.VerifyNone(t)

	loginEnv(t)
	require.NoError(t, auth.SelectOrg(testOrgA))
	fake := &fakeNullify{live: "router-token"}
	ctx, s := startMCP(t, fake)
	require.Contains(t, mcpCall(t, ctx, s, nil), "Organization: acme-web")

	var wg sync.WaitGroup
	results := make([]string, 12)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var args map[string]any
			if i%2 != 0 {
				args = map[string]any{"org": "acme-payments"}
			}
			results[i] = mcpCall(t, ctx, s, args)
		}()
	}
	wg.Wait()

	for i, out := range results {
		want := "Organization: acme-web"
		if i%2 != 0 {
			want = "Organization: acme-payments"
		}
		require.Contains(t, out, want)
		require.NotContains(t, out, `"isError":true`)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	require.Equal(t, 1, fake.lists)
	require.Len(t, fake.apiCalls, 13)
}

func TestMCPDefaultOrgListFailureCanRecover(t *testing.T) {
	loginEnv(t)
	require.NoError(t, auth.SelectOrg(testOrgA))
	fake := &fakeNullify{live: "router-token"}
	ctx, s := startMCP(t, fake)
	require.Contains(t, mcpCall(t, ctx, s, nil), "Organization: acme-web")

	oldTTL := mcpOrgCacheTTL
	mcpOrgCacheTTL = -time.Second
	t.Cleanup(func() { mcpOrgCacheTTL = oldTTL })
	fake.mu.Lock()
	fake.listStatus = http.StatusServiceUnavailable
	fake.mu.Unlock()
	out := mcpCall(t, ctx, s, nil)
	require.Contains(t, out, `"isError":true`)
	require.Contains(t, out, "status 503")
	fake.mu.Lock()
	require.Len(t, fake.apiCalls, 1)
	fake.listStatus = 0
	fake.mu.Unlock()

	out = mcpCall(t, ctx, s, nil)
	require.Contains(t, out, "Organization: acme-web")
	require.NotContains(t, out, `"isError":true`)
}

func TestMCPMachineTokenDefaultDoesNotListOrgs(t *testing.T) {
	for _, tt := range []struct {
		name string
		id   string
	}{
		{"token scope", ""},
		{"explicit owner id", "2002002"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			loginEnv(t)
			t.Setenv("NULLIFY_TOKEN", "machine-token")
			t.Setenv("NULLIFY_GITHUB_OWNER_ID", tt.id)
			fake := &fakeNullify{live: "machine-token"}
			ctx, s := startMCP(t, fake)

			for range 2 {
				out := mcpCall(t, ctx, s, nil)
				require.NotContains(t, out, `"isError":true`)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			require.Zero(t, fake.lists)
			require.Equal(t, []string{
				"Bearer machine-token " + tt.id,
				"Bearer machine-token " + tt.id,
			}, fake.apiCalls)
		})
	}
}

func TestMCPDefaultRepository(t *testing.T) {
	detected := func() string { return "acme/widgets" }
	nothing := func() string { return "" }

	tests := []struct {
		name   string
		flag   string
		detect func() string
		want   string
	}{
		{name: "the flag wins", flag: "acme/gadgets", detect: detected, want: "acme/gadgets"},
		{name: "the git remote is the fallback", detect: detected, want: "acme/widgets"},
		{name: "a blank flag is no flag", flag: "  ", detect: detected, want: "acme/widgets"},
		{name: "no repository means every repository", detect: nothing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, mcp.Defaults{Repository: tt.want}, mcpDefaults(tt.flag, tt.detect))
		})
	}
}

func TestMCPRemoteFlags(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		remote  bool
		url     string
		wantErr string
	}{
		{name: "local by default", args: nil, url: "https://mcp.nullify.ai/mcp"},
		{name: "remote", args: []string{"--remote"}, remote: true, url: "https://mcp.nullify.ai/mcp"},
		{name: "remote URL", args: []string{"--remote", "--remote-url", "https://mcp.eu.nullify.ai/mcp"}, remote: true, url: "https://mcp.eu.nullify.ai/mcp"},
		{name: "remote URL without remote", args: []string{"--remote-url", "https://mcp.nullify.ai/mcp"}, wantErr: "--remote-url needs --remote"},
		{name: "tools with remote", args: []string{"--remote", "--tools", "all"}, wantErr: "apply to the local server"},
		{name: "repo with remote", args: []string{"--remote", "--repo", "acme/api"}, wantErr: "apply to the local server"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flags := pflag.NewFlagSet("serve", pflag.ContinueOnError)
			addMCPServeFlags(flags)
			require.NoError(t, flags.Parse(tt.args))

			remote, url, err := mcpRemoteFlags(flags)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.remote, remote)
			require.Equal(t, tt.url, url)
		})
	}
}

func TestMCPRemoteClientRefusesHostsOutsideNullify(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, raw := range []string{"http://mcp.nullify.ai/mcp", "https://mcp.example.com/mcp"} {
		_, err := newMCPRemoteClient(raw)
		require.Error(t, err, raw)
	}
}

func TestMCPRelayClientUsesTheTokenInTheEnvironment(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_MCP_TOKEN", " test-relay-token\n")

	relay, err := newMCPRelayClient("https://mcp.nullify.ai/mcp")
	require.NoError(t, err)
	require.Equal(t, "test-relay-token", relay.StaticToken)

	login, err := newMCPRemoteClient("https://mcp.nullify.ai/mcp")
	require.NoError(t, err)
	require.Empty(t, login.StaticToken)

	_, err = newMCPRelayClient("https://mcp.example.com/mcp")
	require.Error(t, err)

	t.Setenv("NULLIFY_MCP_TOKEN", "")
	relay, err = newMCPRelayClient("https://mcp.nullify.ai/mcp")
	require.NoError(t, err)
	require.Empty(t, relay.StaticToken)
}
