package mcpremote

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// session drives a relay over pipes, one message at a time, like an MCP
// client that waits for each reply.
type session struct {
	t     *testing.T
	in    *io.PipeWriter
	out   *bufio.Reader
	done  chan error
	close sync.Once
}

func startRelay(t *testing.T, client *Client) *session {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	relay := &Relay{Client: client, In: inR, Out: outW, Log: io.Discard}

	s := &session{t: t, in: inW, out: bufio.NewReader(outR), done: make(chan error, 1)}
	go func() {
		err := relay.Run(context.Background())
		outW.Close()
		s.done <- err
	}()
	t.Cleanup(s.stop)
	return s
}

func (s *session) send(msg string) {
	_, err := io.WriteString(s.in, msg+"\n")
	require.NoError(s.t, err)
}

func (s *session) call(msg string) map[string]any {
	s.send(msg)
	line, err := s.out.ReadBytes('\n')
	require.NoError(s.t, err)
	var reply map[string]any
	require.NoError(s.t, json.Unmarshal(line, &reply), string(line))
	return reply
}

func (s *session) stop() {
	s.close.Do(func() {
		s.in.Close()
		select {
		case err := <-s.done:
			require.NoError(s.t, err)
		case <-time.After(5 * time.Second):
			s.t.Error("relay did not stop")
		}
	})
}

func errorMessage(t *testing.T, reply map[string]any) string {
	t.Helper()
	e, ok := reply["error"].(map[string]any)
	require.True(t, ok, "want a JSON-RPC error, got %v", reply)
	return e["message"].(string)
}

const (
	initializeMsg  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	initializedMsg = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	listMsg        = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	callMsg        = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nullify_get_finding","arguments":{"id":"f-1"}}}`
)

func TestRelayServesHostedToolsAfterSigningIn(t *testing.T) {
	f := newFakeHosted(t)
	store := tempStore(t)
	var prompt bytes.Buffer
	s := startRelay(t, f.client(t, store, &prompt))

	initReply := s.call(initializeMsg)
	require.Equal(t, "2025-06-18", initReply["result"].(map[string]any)["protocolVersion"])
	s.send(initializedMsg)

	tools := s.call(listMsg)
	require.Equal(t, float64(2), tools["id"])
	names := []string{}
	for _, tool := range tools["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	require.Equal(t, []string{"nullify_find_findings", "nullify_get_finding"}, names)

	called := s.call(callMsg)
	text := called["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	require.JSONEq(t, `{"name":"nullify_get_finding","arguments":{"id":"f-1"}}`, text)
	s.stop()

	f.mu.Lock()
	defer f.mu.Unlock()

	require.Len(t, f.registrations, 1)
	reg := f.registrations[0]
	require.Equal(t, "none", reg["token_endpoint_auth_method"])
	require.Equal(t, []any{"authorization_code", "refresh_token"}, reg["grant_types"])
	require.Equal(t, []any{"code"}, reg["response_types"])
	redirects := reg["redirect_uris"].([]any)
	require.Len(t, redirects, 1)
	redirect, err := url.Parse(redirects[0].(string))
	require.NoError(t, err)
	require.Equal(t, "http", redirect.Scheme)
	require.Equal(t, "127.0.0.1", redirect.Hostname())
	require.Equal(t, "/callback", redirect.Path)

	require.Len(t, f.authorizes, 1)
	auth := f.authorizes[0]
	require.Equal(t, "S256", auth.Get("code_challenge_method"))
	require.Equal(t, "code", auth.Get("response_type"))
	require.Equal(t, "client-1", auth.Get("client_id"))
	require.Equal(t, redirects[0], auth.Get("redirect_uri"))
	require.Equal(t, f.srv.URL+"/mcp", auth.Get("resource"))
	require.Len(t, auth.Get("state"), 43)

	require.Len(t, f.tokenForms, 1)
	form := f.tokenForms[0]
	require.Equal(t, "authorization_code", form.Get("grant_type"))
	require.Equal(t, redirects[0], form.Get("redirect_uri"))
	require.Equal(t, f.srv.URL+"/mcp", form.Get("resource"))

	for _, h := range f.mcpCalls[1:] {
		require.Equal(t, "Bearer test-access-1", h.Get("Authorization"))
	}
	last := f.mcpCalls[len(f.mcpCalls)-1]
	require.Equal(t, "test-session", last.Get("Mcp-Session-Id"))
	require.Equal(t, "2025-06-18", last.Get("MCP-Protocol-Version"))

	info, err := os.Stat(store.Path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	for _, secret := range []string{"test-access-1", "test-refresh-1", "test-code-1", form.Get("code_verifier")} {
		require.NotContains(t, prompt.String(), secret)
	}
	require.Contains(t, prompt.String(), "Sign in to the Nullify MCP server")
}

func TestRelayReusesItsRegistrationAndToken(t *testing.T) {
	f := newFakeHosted(t)
	store := tempStore(t)

	first := startRelay(t, f.client(t, store, io.Discard))
	first.call(listMsg)
	first.stop()

	client := f.client(t, store, io.Discard)
	client.OpenBrowser = func(string) error {
		t.Error("a stored valid token must not open the browser")
		return nil
	}
	second := startRelay(t, client)
	require.Contains(t, second.call(listMsg), "result")
	second.stop()

	require.Len(t, f.registrations, 1)
	require.Len(t, f.tokenForms, 1)
}

func TestRelayRefreshesAnExpiredToken(t *testing.T) {
	f := newFakeHosted(t)
	store := tempStore(t)
	first := startRelay(t, f.client(t, store, io.Discard))
	first.call(listMsg)
	first.stop()

	client := f.client(t, store, io.Discard)
	client.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	client.OpenBrowser = func(string) error {
		t.Error("a refresh must not open the browser")
		return nil
	}
	second := startRelay(t, client)
	require.Contains(t, second.call(listMsg), "result")
	second.stop()

	require.Len(t, f.tokenForms, 2)
	refresh := f.tokenForms[1]
	require.Equal(t, "refresh_token", refresh.Get("grant_type"))
	require.Equal(t, "test-refresh-1", refresh.Get("refresh_token"))
	require.Equal(t, "client-1", refresh.Get("client_id"))
	require.Equal(t, f.srv.URL+"/mcp", refresh.Get("resource"))
	require.Equal(t, "Bearer test-access-2", f.mcpCalls[len(f.mcpCalls)-1].Get("Authorization"))
}

func TestRelaySignsInAgainWhenTheRefreshIsRefused(t *testing.T) {
	f := newFakeHosted(t)
	store := tempStore(t)
	first := startRelay(t, f.client(t, store, io.Discard))
	first.call(listMsg)
	first.stop()

	f.mu.Lock()
	f.refuseRefresh = true
	f.mu.Unlock()
	client := f.client(t, store, io.Discard)
	client.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	second := startRelay(t, client)
	require.Contains(t, second.call(listMsg), "result")
	second.stop()

	require.Len(t, f.authorizes, 2)
	require.Len(t, f.registrations, 1, "the registered redirect URI is reused")
	require.Equal(t, "authorization_code", f.tokenForms[len(f.tokenForms)-1].Get("grant_type"))
}

func TestRelayReplacesATokenTheServerRefuses(t *testing.T) {
	f := newFakeHosted(t)
	s := startRelay(t, f.client(t, tempStore(t), io.Discard))
	s.call(listMsg)

	f.mu.Lock()
	f.live = "test-access-revoked"
	f.mu.Unlock()
	require.Contains(t, s.call(listMsg), "result")
	s.stop()

	require.Equal(t, "refresh_token", f.tokenForms[len(f.tokenForms)-1].Get("grant_type"))
	require.Len(t, f.authorizes, 1)
}

func TestRelayRefusals(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(f *fakeHosted)
		want    string
		noToken bool
	}{
		{name: "token refused after a refresh", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusUnauthorized }, want: "refused the sign-in (HTTP 401)"},
		{name: "access denied", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusForbidden }, want: "denied access (HTTP 403)"},
		{name: "server error", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusBadGateway }, want: "returned HTTP 502"},
		{name: "request without a reply", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusAccepted }, want: "sent no reply"},
		{name: "redirect not followed", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusFound }, want: "does not follow redirects"},
		{name: "resource names another server", setup: func(f *fakeHosted) { f.resource["resource"] = "https://mcp.example.com/mcp" }, want: "names resource", noToken: true},
		{name: "no authorization server", setup: func(f *fakeHosted) { f.resource["authorization_servers"] = []string{} }, want: "names no authorization server", noToken: true},
		{name: "authorization server outside the policy", setup: func(f *fakeHosted) {
			f.resource["authorization_servers"] = []string{"https://auth.example.com/auth/mcp"}
		}, want: "authorization server refused", noToken: true},
		{name: "issuer mismatch", setup: func(f *fakeHosted) { f.metadata["issuer"] = "http://other.example/auth/mcp" }, want: "names issuer", noToken: true},
		{name: "no S256", setup: func(f *fakeHosted) { f.metadata["code_challenge_methods_supported"] = []string{"plain"} }, want: "PKCE with S256", noToken: true},
		{name: "no public clients", setup: func(f *fakeHosted) {
			f.metadata["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
		}, want: "does not accept public clients", noToken: true},
		{name: "token endpoint on another host", setup: func(f *fakeHosted) { f.metadata["token_endpoint"] = "https://evil.example/token" }, want: "token endpoint", noToken: true},
		{name: "registration endpoint on another host", setup: func(f *fakeHosted) {
			f.metadata["registration_endpoint"] = "https://evil.example/register"
		}, want: "registration endpoint", noToken: true},
		{name: "confidential registration", setup: func(f *fakeHosted) { f.registerReply = map[string]any{"client_secret": "test-secret"} }, want: "confidential client", noToken: true},
		{name: "token is not bearer", setup: func(f *fakeHosted) { f.tokenType = "mac" }, want: "not a bearer token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeHosted(t)
			tt.setup(f)
			s := startRelay(t, f.client(t, tempStore(t), io.Discard))
			require.Contains(t, errorMessage(t, s.call(listMsg)), tt.want)
			s.stop()

			f.mu.Lock()
			defer f.mu.Unlock()
			require.Zero(t, f.redirectHits)
			if tt.noToken {
				require.Empty(t, f.tokenForms)
				require.Empty(t, f.mcpCalls)
			}
		})
	}
}

func TestSignInCallbackRefusals(t *testing.T) {
	tests := []struct {
		name   string
		change func(url.Values)
		want   string
	}{
		{name: "wrong state", change: func(v url.Values) { v.Set("state", "test-forged-state") }, want: "unexpected state"},
		{name: "missing state", change: func(v url.Values) { v.Del("state") }, want: "unexpected state"},
		{name: "authorization error", change: func(v url.Values) { v.Del("code"); v.Set("error", "access_denied") }, want: "returned access_denied"},
		{name: "unsafe error text", change: func(v url.Values) { v.Set("error", "\x1b[2Jboom") }, want: "returned an error"},
		{name: "another issuer", change: func(v url.Values) { v.Set("iss", "https://evil.example") }, want: "another issuer"},
		{name: "missing issuer", change: func(v url.Values) { v.Del("iss") }, want: "another issuer"},
		{name: "missing code", change: func(v url.Values) { v.Del("code") }, want: "no authorization code"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeHosted(t)
			client := f.client(t, tempStore(t), io.Discard)
			client.OpenBrowser = f.browser(tt.change)

			err := client.SignIn(context.Background())
			require.ErrorContains(t, err, tt.want)
			require.Empty(t, f.tokenForms)
		})
	}
}

func TestSignInTimesOut(t *testing.T) {
	f := newFakeHosted(t)
	client := f.client(t, tempStore(t), io.Discard)
	client.OpenBrowser = func(string) error { return nil }
	client.SignInWait = 50 * time.Millisecond

	require.ErrorContains(t, client.SignIn(context.Background()), "timed out")
}

func TestRelayReadsEventStreamReplies(t *testing.T) {
	f := newFakeHosted(t)
	f.sse = true
	s := startRelay(t, f.client(t, tempStore(t), io.Discard))

	reply := s.call(listMsg)
	require.Equal(t, float64(2), reply["id"])
	require.Len(t, reply["result"].(map[string]any)["tools"], 2)
}

func TestRelayAnswersAMalformedMessage(t *testing.T) {
	f := newFakeHosted(t)
	s := startRelay(t, f.client(t, tempStore(t), io.Discard))

	reply := s.call(`{"jsonrpc":"2.0","id":`)
	require.Equal(t, float64(-32700), reply["error"].(map[string]any)["code"])
	require.Empty(t, f.mcpCalls)
}

func TestParseServerURL(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{raw: "https://mcp.nullify.ai/mcp"},
		{raw: "https://nullify.ai/mcp"},
		{raw: "https://MCP.Nullify.AI:443/mcp"},
		{raw: "http://mcp.nullify.ai/mcp", want: "must use https"},
		{raw: "https://mcp.example.com/mcp", want: "not a Nullify host"},
		{raw: "https://mcp.nullify.ai.example.com/mcp", want: "not a Nullify host"},
		{raw: "https://evilnullify.ai/mcp", want: "not a Nullify host"},
		{raw: "https://user:pass@mcp.nullify.ai/mcp", want: "user information"},
		{raw: "https://mcp.nullify.ai:8443/mcp", want: "default https port"},
		{raw: "https://mcp.nullify.ai/mcp?x=1", want: "query or fragment"},
		{raw: "https://mcp.nullify.ai/mcp#x", want: "query or fragment"},
		{raw: "mcp.nullify.ai/mcp", want: "invalid MCP server URL"},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			_, err := ParseServerURL(tt.raw, NullifyHosts)
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.want)
			require.False(t, strings.Contains(err.Error(), "pass"), "the error must not echo a password")
		})
	}
}
