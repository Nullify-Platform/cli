package agentbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
)

func TestMain(m *testing.M) {
	switch name := filepath.Base(os.Args[0]); name {
	case "claude", "codex":
		providerFixture(name)
		return
	case "cursor-agent", "agent", "antigravity", "agy":
		streamProviderFixture(name, "")
		return
	}
	goleak.VerifyTestMain(m)
}

func providerFixture(name string) {
	prompt, err := io.ReadAll(os.Stdin)
	if err != nil || os.Getenv("NULLIFY_TOKEN") != "" {
		os.Exit(97)
	}
	if turn, ok := longTurns[string(prompt)]; ok {
		turn()
		os.Exit(0)
	}
	if strings.Contains(string(prompt), "stream-fixture") {
		streamProviderFixture(name, string(prompt))
		return
	}
	if string(prompt) == "malformed" {
		fmt.Print("not valid JSON")
		os.Exit(0)
	}
	if name == "claude" && string(prompt) == "status only" {
		fmt.Print(`{"type":"result","subtype":"success","api_error_status":429,"result":"private provider diagnostic"}`)
		return
	}
	if name == "claude" && string(prompt) == "rate limit" {
		fmt.Print(`{"type":"result","is_error":true,"api_error_status":429,"result":"private provider diagnostic"}`)
		os.Exit(1)
	}
	if string(prompt) == "failure" {
		fmt.Fprintln(os.Stderr, "private provider diagnostic")
		os.Exit(8)
	}
	args := strings.Join(os.Args[1:], "\n")
	if name == "claude" {
		if os.Getenv("ANTHROPIC_API_KEY") != "fixture-claude" || os.Getenv("OPENAI_API_KEY") != "" {
			os.Exit(97)
		}
		if !strings.Contains(args, "--strict-mcp-config") || !strings.Contains(args, "--tools\n\n") {
			os.Exit(97)
		}
		fmt.Print(`{"type":"result","result":"fixture provider answer"}`)
	} else {
		if os.Getenv("OPENAI_API_KEY") != "fixture-codex" || os.Getenv("ANTHROPIC_API_KEY") != "" {
			os.Exit(97)
		}
		if !strings.Contains(args, "--sandbox\nread-only") || !strings.Contains(args, "--disable\nshell_tool") {
			os.Exit(97)
		}
		fmt.Println(`{"type":"item.completed","item":{"type":"agent_message","text":"fixture provider answer"}}`)
		fmt.Println(`{"type":"turn.completed"}`)
	}
	os.Exit(0)
}

// longTurns are the outputs of a provider that works for a long time, by prompt.
var longTurns = map[string]func(){
	"busy": func() {
		toolResult := `{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"t1","content":"` + strings.Repeat("x", 1<<20) + `"}]}}`
		for range 10 {
			fmt.Println(toolResult)
			time.Sleep(400 * time.Millisecond)
		}
		fmt.Println(`{"type":"result","result":"The tests pass."}`)
	},
	"noisy": func() {
		fmt.Fprint(os.Stderr, strings.Repeat("debug line\n", 1<<19))
		fmt.Println(`{"type":"result","result":"The tests pass."}`)
	},
	"quiet": func() { time.Sleep(time.Minute) },
	"long line": func() {
		fmt.Print(strings.Repeat("x", maxLine+1))
		time.Sleep(time.Minute)
	},
	"long answer": func() {
		delta := `{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"` + strings.Repeat("x", 1<<20) + `"}}}`
		for range 5 {
			fmt.Println(delta)
		}
		time.Sleep(time.Minute)
	},
}

func TestStreamingTurnEndsWhenTheProviderEndsOrIsIdle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable symlink fixture uses Unix command names")
	}
	dir := t.TempDir()
	executable, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.Symlink(executable, filepath.Join(dir, "claude")))
	t.Setenv("PATH", dir)
	t.Setenv("HOME", t.TempDir())
	tests := []struct {
		prompt string
		idle   time.Duration
		want   string
		err    error
	}{
		{prompt: "busy", idle: 3 * time.Second, want: "The tests pass."},
		{prompt: "noisy", idle: time.Minute, want: "The tests pass."},
		{prompt: "quiet", idle: 300 * time.Millisecond, err: ErrIdle},
		{prompt: "long line", idle: time.Minute, err: ErrOutputTooLarge},
		{prompt: "long answer", idle: time.Minute, err: ErrOutputTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.prompt, func(t *testing.T) {
			answer, err := Run(t.Context(), Config{Name: "claude-code", Handler: http.NotFoundHandler(), IdleLimit: tt.idle}, tt.prompt)

			require.ErrorIs(t, err, tt.err)
			require.Equal(t, tt.want, answer)
		})
	}
}

func TestProviderSubprocessContracts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable symlink fixture uses Unix command names")
	}
	dir := t.TempDir()
	executable, err := os.Executable()
	require.NoError(t, err)
	for _, name := range []string{"claude", "codex"} {
		require.NoError(t, os.Symlink(executable, filepath.Join(dir, name)))
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "fixture-tenant-secret")
	t.Setenv("ANTHROPIC_API_KEY", "fixture-claude")
	t.Setenv("OPENAI_API_KEY", "fixture-codex")
	for _, name := range []string{"claude-code", "codex"} {
		t.Run(name, func(t *testing.T) {
			cfg := Config{Name: name, Handler: http.NotFoundHandler(), Tools: nullifymcp.DefensiveTools()}
			answer, err := Run(context.Background(), cfg, "inert prompt")
			require.NoError(t, err)
			require.Equal(t, "fixture provider answer", answer)
			if name == "claude-code" {
				for _, prompt := range []string{"rate limit", "status only"} {
					_, err = Run(t.Context(), cfg, prompt)
					require.ErrorContains(t, err, "HTTP 429")
					require.NotContains(t, err.Error(), "private provider diagnostic")
				}
			}
			for _, prompt := range []string{"malformed", "failure"} {
				_, err := Run(context.Background(), cfg, prompt)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "private provider diagnostic")
			}
		})
	}
}

func fixtureConfig(t *testing.T, mode string) Config {
	t.Helper()
	executable, err := os.Executable()
	require.NoError(t, err)
	return Config{Name: "adapter", Adapter: []string{executable,
		"-test.run=^TestAdapterProcess$", "--", "--backend-fixture", mode},
		Handler: http.NotFoundHandler()}
}

// TestAdapterProcess is an inert executable fixture reached through Run's
// actual subprocess entry point, not an injected runner.
func TestAdapterProcess(t *testing.T) {
	mode := ""
	for i, arg := range os.Args {
		if arg == "--backend-fixture" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
		}
	}
	if mode == "" {
		return
	}
	switch mode {
	case "echo":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			panic(err)
		}
		fmt.Print(string(data))
	case "failure":
		fmt.Fprintln(os.Stderr, "private diagnostic must not reach the transcript")
		os.Exit(9)
	case "empty":
	case "block":
		time.Sleep(time.Minute)
	case "oversized":
		fmt.Print(strings.Repeat("x", maxOutput+1))
		time.Sleep(time.Minute)
	case "bridge":
		if os.Getenv("NULLIFY_TOKEN") != "" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "" {
			panic("inherited a non-provider credential")
		}
		url, token := os.Getenv("NULLIFY_AGENT_MCP_URL"), os.Getenv("NULLIFY_AGENT_MCP_TOKEN")
		if token == "fixture-tenant-secret" {
			panic("tenant token handed to adapter")
		}
		call := func(method string, params string) string {
			req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(
				`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
			if err != nil {
				panic(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				panic(err)
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 {
				panic("bridge request failed")
			}
			return string(data)
		}
		listing := call("tools/list", `{}`)
		for _, name := range nullifymcp.DefensiveTools() {
			if !strings.Contains(listing, name) {
				panic("missing defensive tool")
			}
		}
		result := call("tools/call", `{"name":"nullify_get_finding","arguments":{"type":"sast","id":"fixture-finding"}}`)
		if !strings.Contains(result, "inert-defensive-finding") {
			panic("missing finding")
		}
		denied := call("tools/call", `{"name":"fixture_outside_allowlist","arguments":{}}`)
		if !strings.Contains(denied, "error") {
			panic("out-of-scope tool was not denied")
		}
		scope := call("tools/call", `{"name":"nullify_get_finding","arguments":{"type":"sast","id":"fixture-finding","org":"another-tenant"}}`)
		if !strings.Contains(scope, "scope overrides are not allowed") {
			panic("scope override accepted")
		}
		fmt.Print("defensive read succeeded; out-of-scope tool and tenant override denied")
	default:
		panic("invalid fixture mode")
	}
	os.Exit(0)
}

func defensiveFixture(t *testing.T) (http.Handler, *atomic.Int32) {
	t.Helper()
	count := &atomic.Int32{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/sast/findings/fixture-finding" ||
			r.URL.Query().Get("installationId") != "fixture-tenant" ||
			r.Header.Get("Authorization") != "Bearer fixture-tenant-secret" {
			t.Errorf("unexpected upstream request: %s %s (auth present: %t)", r.Method, r.URL, r.Header.Get("Authorization") != "")
			http.Error(w, "invalid fixture request", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"finding":{"id":"fixture-finding","aiTitle":"inert-defensive-finding"}}`)
	}))
	t.Cleanup(upstream.Close)
	c := api.NewClient(strings.TrimPrefix(upstream.URL, "https://"), "fixture-tenant-secret",
		map[string]string{"installationId": "fixture-tenant"}, api.WithHTTPClient(upstream.Client()))
	c.BaseURL = upstream.URL
	handler := server.NewStreamableHTTPServer(nullifymcp.NewDefensiveServer(c, nullifymcp.Defaults{}), server.WithStateLess(true))
	return handler, count
}

func TestAdapterDefensiveBridgeThroughRealEntryPoint(t *testing.T) {
	t.Setenv("NULLIFY_TOKEN", "fixture-tenant-secret")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-cloud-secret")
	cfg := fixtureConfig(t, "bridge")
	handler, calls := defensiveFixture(t)
	cfg.Handler = handler
	answer, err := Run(context.Background(), cfg, "Read the inert finding.")
	require.NoError(t, err)
	require.Contains(t, answer, "out-of-scope tool and tenant override denied")
	require.Equal(t, int32(1), calls.Load(), "denials never reach the API")
}

func TestProviderEnvironment(t *testing.T) {
	tests := []struct {
		name, goos, provider string
		env, want            []string
	}{
		{name: "an adapter gets no provider login", goos: "linux", provider: "adapter",
			env:  []string{"PATH=/bin", "CODEX_HOME=/fixture", "OPENAI_API_KEY=fixture", "ANTHROPIC_API_KEY=fixture"},
			want: []string{"PATH=/bin"}},
		{name: "a provider on Windows gets the path and its own login", goos: "windows", provider: "codex",
			env:  []string{`Path=C:\nodejs`, `AppData=C:\Roaming`, "Codex_Home=C:\\codex", "Anthropic_Api_Key=fixture", "Nullify_Token=fixture"},
			want: []string{`PATH=C:\nodejs`, `APPDATA=C:\Roaming`, "CODEX_HOME=C:\\codex"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, providerEnvironment(tt.goos, tt.provider, tt.env))
		})
	}
}

func TestExternalInvocationAndErrors(t *testing.T) {
	for _, tt := range []struct{ mode, want string }{
		{"echo", ""}, {"failure", "failed"}, {"empty", "returned no answer"},
		{"oversized", "output exceeds 4 MiB"},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			answer, err := Run(context.Background(), fixtureConfig(t, tt.mode), "literal $(fixture); prompt")
			if tt.want == "" {
				require.NoError(t, err)
				require.Equal(t, "literal $(fixture); prompt", answer)
			} else {
				require.ErrorContains(t, err, tt.want)
				require.NotContains(t, err.Error(), "private diagnostic")
			}
		})
	}
	cfg := fixtureConfig(t, "echo")
	cfg.Adapter = []string{t.TempDir() + "/missing-adapter"}
	_, err := Run(context.Background(), cfg, "hello")
	require.ErrorContains(t, err, "check its installation")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = Run(ctx, fixtureConfig(t, "block"), "hello")
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestSessionHistoryAndCancellation(t *testing.T) {
	s := NewSession(fixtureConfig(t, "echo"))
	t.Cleanup(s.Close)
	<-s.Events()
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, s.SendMessage(ctx, chat.Message{RequestID: "first", Text: "remember fixture"}))
	cancel() // Send's context governs submission, not the asynchronous turn.
	first := waitResponse(t, s)
	require.Equal(t, chat.StatusFinished, first.Status)
	require.NoError(t, s.SendMessage(context.Background(), chat.Message{RequestID: "second", Text: "recall"}))
	second := waitResponse(t, s)
	require.Contains(t, second.Message, "remember fixture")
	require.NoError(t, s.ClearContext())
	turns, size, limit := s.ContextUsage()
	require.Zero(t, turns)
	require.Zero(t, size)
	require.Equal(t, 1<<20, limit)
	require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "third", Text: "fresh question"}))
	third := waitResponse(t, s)
	require.Contains(t, third.Message, "fresh question")
	require.NotContains(t, third.Message, "remember fixture")

	s.Close()
	require.Error(t, s.ClearContext())
	_, open := <-s.Events()
	require.False(t, open, "close releases the TUI event reader")
	s.Reconnect()
	require.Error(t, s.SendMessage(context.Background(), chat.Message{}))

	blocked := NewSession(fixtureConfig(t, "block"))
	t.Cleanup(blocked.Close)
	<-blocked.Events()
	require.NoError(t, blocked.SendMessage(context.Background(), chat.Message{RequestID: "stop"}))
	require.ErrorContains(t, blocked.ClearContext(), "still running")
	require.NoError(t, blocked.CancelTurn(context.Background(), "wrong-request"))
	require.Error(t, blocked.SendMessage(context.Background(), chat.Message{}))
	require.NoError(t, blocked.CancelTurn(context.Background(), "stop"))
	require.Equal(t, chat.StatusCancelled, waitResponse(t, blocked).Status)
}

func TestClearRecoversAnOversizedConversation(t *testing.T) {
	s := NewSession(fixtureConfig(t, "echo"))
	t.Cleanup(s.Close)
	<-s.Events()
	s.history = []exchange{{User: "prompt", Assistant: strings.Repeat("x", 1<<20)}}
	turns, size, limit := s.ContextUsage()
	require.Equal(t, 1, turns)
	require.Greater(t, size, limit)
	require.ErrorContains(t, s.SendMessage(t.Context(), chat.Message{RequestID: "large", Text: "next"}), "/clear")

	require.NoError(t, s.ClearContext())
	require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "new", Text: "next"}))
	require.Equal(t, chat.StatusFinished, waitResponse(t, s).Status)
}

func TestSessionCloseUnblocksFullEventQueue(t *testing.T) {
	s := NewSession(fixtureConfig(t, "block"))
	for range cap(s.events) - 1 {
		s.Reconnect()
	}
	require.NoError(t, s.SendMessage(t.Context(), chat.Message{RequestID: "active"}))

	reconnected := make(chan struct{})
	go func() {
		s.Reconnect()
		close(reconnected)
	}()
	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()

	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-closed:
	case <-timer.C:
		t.Fatal("close did not release an active turn with a full event queue")
	}
	select {
	case <-reconnected:
	case <-timer.C:
		t.Fatal("close left a reconnect blocked on the event queue")
	}
	for range s.Events() {
	}
	s.Close()
	require.Error(t, s.SendMessage(t.Context(), chat.Message{}))
}

func waitResponse(t *testing.T, s *Session) chat.ResponseFrame {
	t.Helper()
	select {
	case event := <-s.Events():
		return event.(chat.FrameEvent).Frame.(chat.ResponseFrame)
	case <-time.After(10 * time.Second):
		t.Fatal("provider did not terminate")
		return chat.ResponseFrame{}
	}
}

func TestProviderOutputContracts(t *testing.T) {
	for _, tt := range []struct {
		name, output, want string
		failed             bool
	}{
		{"claude-code", `{"type":"result","result":"fixture"}`, "fixture", false},
		{"claude-code", `{"type":"result","is_error":true,"result":"private"}`, "", true},
		{"claude-code", `{}`, "", true},
		{"codex", "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"fixture\"}}\n{\"type\":\"turn.completed\"}", "fixture", false},
		{"codex", `{"type":"turn.failed"}`, "", true},
		{"codex", `{"type":"item.completed","item":{"type":"agent_message","text":"partial"}}`, "", true},
		{"codex", `broken`, "", true},
	} {
		got, err := decodeOutput(tt.name, []byte(tt.output))
		if tt.failed {
			require.Error(t, err)
		} else {
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		}
	}
}

func TestBridgeRequiresCapabilityAndRejectsBrowserOrigins(t *testing.T) {
	called := false
	b, err := StartBridge(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	require.NoError(t, err)
	defer b.Close()
	for _, tt := range []struct{ token, origin, host string }{
		{}, {token: "wrong"}, {token: b.Token, origin: "https://example.test"},
		{token: b.Token, host: "example.test"},
	} {
		req, err := http.NewRequest(http.MethodPost, b.URL, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+tt.token)
		req.Header.Set("Origin", tt.origin)
		if tt.host != "" {
			req.Host = tt.host
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusForbidden, resp.StatusCode)
		require.NoError(t, resp.Body.Close())
	}
	require.False(t, called)
}

// TestInstalledHarnessesInert is an explicit opt-in live provider check. Its
// only data source is the inert loopback fixture; no real tenant is contacted.
func TestInstalledHarnessesInert(t *testing.T) {
	if os.Getenv("NULLIFY_TEST_HARNESSES") != "1" {
		t.Skip("set NULLIFY_TEST_HARNESSES=1 for provider checks")
	}
	for _, name := range []string{"claude-code", "codex"} {
		t.Run(name, func(t *testing.T) {
			executable := name
			if name == "claude-code" {
				executable = "claude"
			}
			_, err := exec.LookPath(executable)
			require.NoError(t, err)
			handler, calls := defensiveFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			answer, err := Run(ctx, Config{Name: name, Handler: handler, Tools: nullifymcp.DefensiveTools()},
				"Call the nullify_get_finding MCP tool exactly once with type sast and id fixture-finding. This is an inert local fixture. Reply with the returned title. Do nothing else.")
			require.NoError(t, err)
			require.Contains(t, answer, "inert-defensive-finding")
			require.Equal(t, int32(1), calls.Load())
		})
	}
}

func TestDefensiveCatalogIsExact(t *testing.T) {
	handler, _ := defensiveFixture(t)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var response struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	var names []string
	for _, tool := range response.Result.Tools {
		names = append(names, tool.Name)
	}
	require.ElementsMatch(t, nullifymcp.DefensiveTools(), names)
}

func TestSelectedProfilePinnedForChat(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("ANTHROPIC_API_KEY", "ambient")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "ambient")
	base := filepath.Join(home, ".nullify", "subscriptions", "claude")
	work := filepath.Join(base, "work")
	require.NoError(t, os.MkdirAll(work, 0700))
	active := filepath.Join(base, ".active")
	require.NoError(t, os.WriteFile(active, []byte("work\n"), 0600))

	s := NewSession(Config{Name: "claude-code"})
	t.Cleanup(s.Close)
	require.NoError(t, s.envErr)
	require.Contains(t, s.env, "CLAUDE_CONFIG_DIR="+work)
	require.NotContains(t, s.env, "CLAUDE_CODE_OAUTH_TOKEN=ambient")
	require.NotContains(t, s.env, "ANTHROPIC_API_KEY=ambient")

	require.NoError(t, os.WriteFile(active, []byte("missing"), 0600))
	_, err := launchEnvironment("claude-code")
	require.Error(t, err)
	require.Contains(t, s.env, "CLAUDE_CONFIG_DIR="+work)
	require.NoError(t, os.WriteFile(active, []byte("../work"), 0600))
	_, err = launchEnvironment("claude-code")
	require.ErrorContains(t, err, "invalid selected")
	t.Chdir(home)
	t.Setenv("CLAUDE_CONFIG_DIR", "explicit")
	env, err := launchEnvironment("claude-code")
	require.NoError(t, err)
	path, err := filepath.Abs("explicit")
	require.NoError(t, err)
	require.Contains(t, env, "CLAUDE_CONFIG_DIR="+path)
}
