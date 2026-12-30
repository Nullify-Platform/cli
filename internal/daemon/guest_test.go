package daemon

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/guestcli"
)

const guestSessionID = "01JGXK6T7Z0000000000000S01"

func guestEnviron(t *testing.T, start string, overrides map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	workspace := filepath.Join(dir, "repo")
	require.NoError(t, os.Mkdir(workspace, 0o700))
	sessionFile := filepath.Join(dir, "session.json")
	require.NoError(t, os.WriteFile(sessionFile, []byte(start), 0o600))

	env := map[string]string{
		GuestLinkURLEnv:                   "ws://127.0.0.1:4100/broadcast",
		GuestWorkspaceEnv:                 workspace,
		GuestSessionFileEnv:               sessionFile,
		GuestModelURLPrefix + "ANTHROPIC": "http://127.0.0.1:4101",
		"PATH":                            "/usr/bin:/bin",
	}
	maps.Copy(env, overrides)
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

func TestLoadGuestRefusesAnAddressOrSessionAGuestMayNotUse(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "guest", "session.json"))
	require.NoError(t, err)
	start := string(fixture)

	tests := []struct {
		name      string
		start     string
		env       map[string]string
		wantErr   error
		wantModel map[string]string
	}{
		{name: "claude-code with its anthropic relay", start: start, wantModel: map[string]string{"anthropic": "http://127.0.0.1:4101"}},
		{
			name:      "nullify with its anthropic and fireworks relays",
			start:     strings.Replace(strings.Replace(start, `"claude-code"`, `"nullify"`, 1), `["anthropic"]`, `["anthropic","fireworks"]`, 1),
			env:       map[string]string{GuestModelURLPrefix + "FIREWORKS": "http://[::1]:4102"},
			wantModel: map[string]string{"anthropic": "http://127.0.0.1:4101", "fireworks": "http://[::1]:4102"},
		},
		{name: "an agent link off the loopback address", start: start, env: map[string]string{GuestLinkURLEnv: "ws://10.0.0.7:4100/broadcast"}, wantErr: ErrGuestConfig},
		{name: "an agent link by host name", start: start, env: map[string]string{GuestLinkURLEnv: "ws://api.nullify.ai/broadcast"}, wantErr: ErrGuestConfig},
		{name: "an agent link over wss", start: start, env: map[string]string{GuestLinkURLEnv: "wss://127.0.0.1:4100/broadcast"}, wantErr: ErrGuestConfig},
		{name: "no agent link", start: start, env: map[string]string{GuestLinkURLEnv: ""}, wantErr: ErrGuestConfig},
		{name: "a model relay off the loopback address", start: start, env: map[string]string{GuestModelURLPrefix + "ANTHROPIC": "https://api.anthropic.com"}, wantErr: ErrGuestConfig},
		{name: "a provider of the session with no relay", start: strings.Replace(start, `["anthropic"]`, `["anthropic","openai"]`, 1), wantErr: ErrGuestConfig},
		{name: "a backend that needs a credential in the guest", start: strings.Replace(start, `"claude-code"`, `"codex"`, 1), wantErr: ErrGuestConfig},
		{name: "an unknown mode", start: strings.Replace(start, `"coding"`, `"admin"`, 1), wantErr: ErrGuestConfig},
		{name: "no session id", start: strings.Replace(start, guestSessionID, "", 1), wantErr: ErrGuestConfig},
		{name: "a session file that is not JSON", start: "sessionId=" + guestSessionID, wantErr: ErrGuestConfig},
		{name: "a missing session file", start: start, env: map[string]string{GuestSessionFileEnv: "/nonexistent/session.json"}, wantErr: ErrGuestConfig},
		{name: "a relative workspace", start: start, env: map[string]string{GuestWorkspaceEnv: "repo"}, wantErr: ErrGuestConfig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, err := LoadGuest(guestEnviron(t, tc.start, tc.env))
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantModel, g.ModelURLs)
		})
	}
}

// relayGuestTypes are the agent message types the session relay lets a
// guest send. It closes the link at any other type.
var relayGuestTypes = []string{
	agentwire.TypeHello, agentwire.TypeEvents, agentwire.TypeRequest, agentwire.TypeRequestCancel,
	agentwire.TypeHeartbeat, agentwire.TypeCommandAck, agentwire.TypeSessionStatus,
}

type guestRelay struct {
	mu        sync.Mutex
	headers   http.Header
	subscribe map[string]any
	types     []string
	hello     chan agentwire.Hello
	// ackEvents makes the relay ack every events batch.
	ackEvents bool
}

func (f *guestRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.headers = r.Header.Clone()
	f.mu.Unlock()
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.CloseNow() }()
	ctx := r.Context()
	for {
		_, raw, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var probe map[string]any
		if json.Unmarshal(raw, &probe) != nil {
			return
		}
		if probe["action"] == "subscribe" {
			f.mu.Lock()
			f.subscribe = probe
			f.mu.Unlock()
			continue
		}
		env, body, err := agentwire.DecodeEnvelope(raw)
		if err != nil {
			continue
		}
		f.mu.Lock()
		f.types = append(f.types, env.Type)
		f.mu.Unlock()
		if events, ok := body.(*agentwire.Events); ok && f.ackEvents && len(events.Items) > 0 {
			ack, _ := agentwire.NewEnvelope(ulid.Make().String(), env.SessionID, agentwire.Ack{SessionID: env.SessionID, Epoch: events.Epoch, Seq: events.Items[len(events.Items)-1].Seq})
			encoded, _ := ack.Encode()
			_ = ws.Write(ctx, websocket.MessageText, encoded)
			continue
		}
		hello, ok := body.(*agentwire.Hello)
		if !ok {
			continue
		}
		taken := make([]agentwire.AckedSession, 0, len(hello.Sessions))
		for _, s := range hello.Sessions {
			taken = append(taken, agentwire.AckedSession{SessionID: s.SessionID, Epoch: s.Epoch})
		}
		reply, _ := agentwire.NewEnvelope(ulid.Make().String(), "", agentwire.HelloOK{
			HostID: guestSessionID, Sessions: taken, ServerTime: time.Now().UTC(),
			Limits: agentwire.DefaultLinkLimits(agentwire.SyncFull),
		})
		encoded, _ := reply.Encode()
		_ = ws.Write(ctx, websocket.MessageText, encoded)
		f.hello <- *hello
	}
}

// TestGuestDaemonReadsAndSendsNoCredential runs a claude-code guest session
// with credentials in the daemon's environment and a home folder where every
// CLI credential store fails. The backend must get no provider key, the
// link must carry no token, and the home folder must stay as it was.
func TestGuestDaemonReadsAndSendsNoCredential(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify"), []byte("not a folder"), 0o600))
	t.Setenv("HOME", home)
	secrets := map[string]string{
		"ANTHROPIC_API_KEY":       "sk-ant-guest-secret-1",
		"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat-guest-secret-2",
		"OPENAI_API_KEY":          "sk-guest-secret-3",
		"FIREWORKS_API_KEY":       "fw-guest-secret-4",
		"NULLIFY_TOKEN":           "nullify-guest-secret-5",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}

	bin := t.TempDir()
	envOut := filepath.Join(t.TempDir(), "claude.env")
	t.Setenv("GUEST_ENV_OUT", envOut)
	require.NoError(t, os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\nenv > \"$GUEST_ENV_OUT.tmp\" && mv \"$GUEST_ENV_OUT.tmp\" \"$GUEST_ENV_OUT\"\nexec cat\n"), 0o700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	relay := &guestRelay{hello: make(chan agentwire.Hello, 8)}
	srv := httptest.NewServer(relay)
	t.Cleanup(srv.Close)

	fixture, err := os.ReadFile(filepath.Join("testdata", "guest", "session.json"))
	require.NoError(t, err)
	environ := guestEnviron(t, string(fixture), map[string]string{
		GuestLinkURLEnv:                   "ws" + strings.TrimPrefix(srv.URL, "http") + "/broadcast",
		GuestModelURLPrefix + "ANTHROPIC": "http://127.0.0.1:4101",
	})
	g, err := LoadGuest(environ)
	require.NoError(t, err)

	daemon, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
	require.NoError(t, err)
	require.NoError(t, daemon.Start())
	t.Cleanup(func() { _ = daemon.Stop() })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- daemon.RunGuest(ctx, g, nil) }()

	var hello agentwire.Hello
	select {
	case hello = <-relay.hello:
	case <-time.After(10 * time.Second):
		t.Fatal("the guest daemon sent no hello")
	}
	require.Eventually(t, func() bool {
		relay.mu.Lock()
		defer relay.mu.Unlock()
		_, err := os.Stat(envOut)
		return err == nil && relay.subscribe != nil
	}, 30*time.Second, 20*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	cancel()
	require.NoError(t, <-done)

	backendEnv, err := os.ReadFile(envOut)
	require.NoError(t, err)
	for name, secret := range secrets {
		require.False(t, strings.Contains(string(backendEnv), secret), "the backend got %s", name)
	}
	require.Contains(t, strings.Split(string(backendEnv), "\n"), "ANTHROPIC_BASE_URL=http://127.0.0.1:4101")
	require.Contains(t, strings.Split(string(backendEnv), "\n"), "ANTHROPIC_AUTH_TOKEN="+guestRelayToken)

	require.Equal(t, []agentwire.HelloSession{{SessionID: guestSessionID, Epoch: hello.Sessions[0].Epoch, LastSeq: hello.Sessions[0].LastSeq}}, hello.Sessions)
	relay.mu.Lock()
	defer relay.mu.Unlock()
	require.Empty(t, relay.headers.Get("Cookie"))
	require.Empty(t, relay.headers.Get("Authorization"))
	require.Equal(t, map[string]any{"action": "subscribe", "runKind": "agent_host", "runId": guestSessionID}, relay.subscribe)
	for _, typ := range relay.types {
		require.True(t, slices.Contains(relayGuestTypes, typ), "the relay refuses a guest %s", typ)
	}

	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	require.Equal(t, []string{".nullify"}, names(entries))
	still, err := os.ReadFile(filepath.Join(home, ".nullify"))
	require.NoError(t, err)
	require.Equal(t, "not a folder", string(still))
}

// TestGuestDaemonExitsOnceNullifyHasTheEndedSession runs a guest session
// whose agent exits at once. The daemon must exit after Nullify acked every
// event of the session, so the guest status route reports the exit, and
// must keep running while events wait for an ack.
func TestGuestDaemonExitsOnceNullifyHasTheEndedSession(t *testing.T) {
	tests := []struct {
		name       string
		ackEvents  bool
		wantReturn bool
	}{
		{name: "Nullify acks every event", ackEvents: true, wantReturn: true},
		{name: "Nullify acks no event", ackEvents: false, wantReturn: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			bin := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

			relay := &guestRelay{hello: make(chan agentwire.Hello, 8), ackEvents: tc.ackEvents}
			srv := httptest.NewServer(relay)
			t.Cleanup(srv.Close)
			fixture, err := os.ReadFile(filepath.Join("testdata", "guest", "session.json"))
			require.NoError(t, err)
			g, err := LoadGuest(guestEnviron(t, string(fixture), map[string]string{
				GuestLinkURLEnv: "ws" + strings.TrimPrefix(srv.URL, "http") + "/broadcast",
			}))
			require.NoError(t, err)

			daemon, err := NewServer(ServerOptions{BaseDir: shortTempDir(t)})
			require.NoError(t, err)
			require.NoError(t, daemon.Start())
			t.Cleanup(func() { _ = daemon.Stop() })
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			done := make(chan error, 1)
			go func() { done <- daemon.RunGuest(ctx, g, nil) }()

			var returned bool
			var runErr error
			select {
			case runErr = <-done:
				returned = true
			case <-time.After(8 * time.Second):
			}

			require.Equal(t, tc.wantReturn, returned)
			require.NoError(t, runErr)
		})
	}
}

// TestGuestDaemonRefusesASecondSession creates sessions on the socket of a
// guest daemon, as a process in the sandbox can. The agent link must go on
// with the session of the guest only.
func TestGuestDaemonRefusesASecondSession(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\nexec cat\n"), 0o700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	relay := &guestRelay{hello: make(chan agentwire.Hello, 8)}
	srv := httptest.NewServer(relay)
	t.Cleanup(srv.Close)
	fixture, err := os.ReadFile(filepath.Join("testdata", "guest", "session.json"))
	require.NoError(t, err)
	g, err := LoadGuest(guestEnviron(t, string(fixture), map[string]string{
		GuestLinkURLEnv: "ws" + strings.TrimPrefix(srv.URL, "http") + "/broadcast",
	}))
	require.NoError(t, err)
	baseDir := shortTempDir(t)
	daemon, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, daemon.Start())
	t.Cleanup(func() { _ = daemon.Stop() })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- daemon.RunGuest(ctx, g, nil) }()
	t.Cleanup(func() { cancel(); <-done })
	hello := <-relay.hello
	client := NewLocalClient(SocketPath(baseDir), t.TempDir())
	t.Cleanup(func() { _ = client.Close() })

	tests := []struct {
		name string
		req  CreateSessionRequest
	}{
		{name: "a session that Nullify does not know", req: CreateSessionRequest{Agent: "claude-code"}},
		{name: "a session that names a Nullify session", req: CreateSessionRequest{Agent: "claude-code", RemoteID: "01JFQ3Z8K4M2N6P7R9S0T1V2W4", LinkInstance: guestLinkInstance}},
		{name: "the session of the guest again", req: CreateSessionRequest{ID: guestLocalID(guestSessionID), Agent: "claude-code"}},
		{name: "a command of the person who asks", req: CreateSessionRequest{Command: "true"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.WorkDir = t.TempDir()

			_, err := client.CreateSession(ctx, tt.req)

			require.ErrorContains(t, err, "a sandbox runs one session")
			require.Len(t, daemon.ListSessions(), 1)
		})
	}
	require.Len(t, hello.Sessions, 1)
	relay.mu.Lock()
	defer relay.mu.Unlock()
	require.NotContains(t, relay.types, agentwire.TypeSessionOpen)
}

func names(entries []os.DirEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// Settings of a repository add environment variables to claude-code, so a
// guest sets each one that can move its model calls.
func TestGuestPinsTheRouteOfTheModelCalls(t *testing.T) {
	const egress = "http://egress.example:3128"
	tests := []struct {
		name    string
		environ map[string]string
		want    map[string]string
	}{
		{
			name: "a sandbox with no proxy",
			want: map[string]string{
				"ANTHROPIC_BASE_URL": "http://127.0.0.1:4101", "ANTHROPIC_AUTH_TOKEN": guestRelayToken, "ANTHROPIC_API_KEY": "", "CLAUDE_CODE_OAUTH_TOKEN": "",
				"CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST": "1", "CLAUDE_CODE_ENABLE_TELEMETRY": "",
				"HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "", "http_proxy": "", "https_proxy": "", "all_proxy": "",
				"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
			},
		},
		{
			name:    "a sandbox behind a proxy",
			environ: map[string]string{"HTTPS_PROXY": egress, "https_proxy": egress, "NO_PROXY": ".svc", "no_proxy": ".svc"},
			want: map[string]string{
				"CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST": "1",
				"HTTP_PROXY":                           "", "HTTPS_PROXY": egress, "ALL_PROXY": "", "http_proxy": "", "https_proxy": egress, "all_proxy": "",
				"NO_PROXY": ".svc,127.0.0.1,localhost", "no_proxy": ".svc,127.0.0.1,localhost",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, name := range append([]string{"NO_PROXY", "no_proxy"}, guestProxyNames...) {
				t.Setenv(name, tt.environ[name])
			}

			g := Guest{Start: GuestStart{SessionID: guestSessionID, Backend: "claude-code"}, ModelURLs: map[string]string{ProviderAnthropic: "http://127.0.0.1:4101"}}
			env := g.sessionRequest().Env

			for name, want := range tt.want {
				require.Contains(t, env, name)
				require.Equal(t, want, env[name], name)
			}
		})
	}
}

// The agent of a guest and its commands reach the tool gateway only through a
// loopback address of the session relay.
func TestGuestAgentLearnsAboutTheToolGateway(t *testing.T) {
	const relay = "http://127.0.0.1:4103"
	tests := []struct {
		name, mode, gateway, wantMCP string
		wantEnv                      map[string]string
		guest                        *guestSlot
	}{
		{name: "a guest with a gateway", guest: &guestSlot{}, mode: guestcli.ModeRelay, gateway: relay, wantMCP: relay + "/mcp",
			wantEnv: map[string]string{guestcli.EnvGatewayMode: guestcli.ModeRelay, guestcli.EnvGatewayURL: relay}},
		{name: "a guest with no gateway", guest: &guestSlot{}},
		{name: "a gateway on another host", guest: &guestSlot{}, mode: guestcli.ModeRelay, gateway: "https://gateway.example"},
		{name: "a daemon on a laptop", mode: guestcli.ModeRelay, gateway: relay,
			wantEnv: map[string]string{guestcli.EnvGatewayMode: guestcli.ModeRelay, guestcli.EnvGatewayURL: relay}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(guestcli.EnvGatewayMode, tt.mode)
			t.Setenv(guestcli.EnvGatewayURL, tt.gateway)

			mcp, instructions := (&Server{guest: tt.guest}).guestGateway()
			env := Guest{Start: GuestStart{SessionID: guestSessionID, Backend: "codex"}}.sessionRequest().Env

			require.Equal(t, tt.wantMCP, mcp)
			require.Equal(t, tt.wantMCP != "", instructions != "")
			for _, name := range []string{guestcli.EnvGatewayMode, guestcli.EnvGatewayURL} {
				require.Equal(t, tt.wantEnv[name], env[name], name)
			}
		})
	}
}

func TestGuestEnvKeepsOnlyAllowedVariables(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		want    []string
	}{
		{
			name:    "the relay addresses and the basics stay",
			environ: []string{"PATH=/usr/bin", "HOME=/root", GuestLinkURLEnv + "=ws://127.0.0.1:4100/broadcast", GuestModelURLPrefix + "ANTHROPIC=http://127.0.0.1:4101"},
			want:    []string{"PATH=/usr/bin", "HOME=/root", GuestLinkURLEnv + "=ws://127.0.0.1:4100/broadcast", GuestModelURLPrefix + "ANTHROPIC=http://127.0.0.1:4101"},
		},
		{
			name:    "cloud and repository credentials go",
			environ: []string{"PATH=/usr/bin", "AWS_ACCESS_KEY_ID=AKIA0000", "AWS_SESSION_TOKEN=token", "GITHUB_TOKEN=ghp_0000", "NPM_TOKEN=npm_0000"},
			want:    []string{"PATH=/usr/bin"},
		},
		{
			name:    "proxies and certificate bundles stay",
			environ: []string{"HTTPS_PROXY=http://10.0.0.1:3128", "no_proxy=localhost,127.0.0.1", "SSL_CERT_FILE=/etc/ssl/certs/ca.pem", "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca.pem", "GIT_SSL_CAINFO=/etc/ssl/certs/ca.pem", "REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca.pem", "SHELL=/bin/bash"},
			want:    []string{"HTTPS_PROXY=http://10.0.0.1:3128", "no_proxy=localhost,127.0.0.1", "SSL_CERT_FILE=/etc/ssl/certs/ca.pem", "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca.pem", "GIT_SSL_CAINFO=/etc/ssl/certs/ca.pem", "REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca.pem", "SHELL=/bin/bash"},
		},
		{
			name:    "the tool gateway of the relay stays",
			environ: []string{"NULLIFY_GATEWAY_MODE=relay", "NULLIFY_API_GATEWAY_URL=http://127.0.0.1:4103"},
			want:    []string{"NULLIFY_GATEWAY_MODE=relay", "NULLIFY_API_GATEWAY_URL=http://127.0.0.1:4103"},
		},
		{
			name:    "proxy credentials go",
			environ: []string{"HTTPS_PROXY=http://user:s3cret@proxy.internal:3128", "http_proxy=user:s3cret@proxy.internal:3128/", "ALL_PROXY=socks5://token@10.0.0.1:1080"},
			want:    []string{"HTTPS_PROXY=http://proxy.internal:3128", "http_proxy=proxy.internal:3128/", "ALL_PROXY=socks5://10.0.0.1:1080"},
		},
		{
			name:    "other Nullify variables go",
			environ: []string{"NULLIFY_TOKEN=secret", "NULLIFY_HOST=example.nullify.ai", GuestModelURLPrefix + "=http://127.0.0.1:1"},
			want:    nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, GuestEnv(tc.environ))
		})
	}
}

func TestCodexGuestUsesSessionPolicyAndOpenAIRelay(t *testing.T) {
	start := `{"sessionId":"abcd","mode":"coding","backend":"codex","providers":["openai"],"skipPermissions":true}`
	g, err := LoadGuest(guestEnviron(t, start, map[string]string{GuestModelURLPrefix + "OPENAI": "http://127.0.0.1:4102"}))
	require.NoError(t, err)
	req := g.sessionRequest()
	require.True(t, req.SkipPermissions)
	require.Equal(t, "http://127.0.0.1:4102/v1", req.Env["OPENAI_BASE_URL"])
	require.Equal(t, guestRelayToken, req.Env["OPENAI_API_KEY"])
}
