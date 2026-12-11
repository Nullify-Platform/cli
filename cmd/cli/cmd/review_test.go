package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/stretchr/testify/require"
)

const reviewChatID = "01JREVIEW"

// reviewServer is a fake Nullify API and chat socket. After sendMessage it sends the frames that script returns for
// the turn's request id, and it accepts every local tool result.
type reviewServer struct {
	*httptest.Server
	script func(requestID string) []string

	mu      sync.Mutex
	sent    []map[string]any
	results []string
}

func newReviewServer(t *testing.T, script func(requestID string) []string) *reviewServer {
	t.Helper()
	s := &reviewServer{script: script}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.Close)
	return s
}

func (s *reviewServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/broadcast" {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		s.mu.Lock()
		s.results = append(s.results, r.URL.Path+" "+body.String())
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"app.nullify.ai"}})
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(1 << 20)
	for {
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var action map[string]any
		_ = json.Unmarshal(data, &action)

		var frames []string
		switch action["action"] {
		case "subscribe":
			frames = []string{reviewFrame("subscription.cursor", `{}`)}
		case "sendMessage":
			s.mu.Lock()
			s.sent = append(s.sent, action)
			s.mu.Unlock()
			frames = s.script(action["requestId"].(string))
		}
		for _, f := range frames {
			if err := conn.Write(r.Context(), websocket.MessageText, []byte(f)); err != nil {
				return
			}
		}
	}
}

func (s *reviewServer) backend(general chat.General) reviewBackend {
	rest := &chat.REST{BaseURL: s.URL, HTTPClient: s.Client(), Query: map[string]string{"githubOwnerId": "42"}, Retries: 0}
	return reviewBackend{
		rest:    rest,
		general: general,
		config: func(chatID string) chat.Config {
			cfg := chat.DefaultConfig()
			cfg.URL = "ws" + strings.TrimPrefix(s.URL, "http") + "/broadcast?tenantId=GitHub-42"
			cfg.Tenant = chat.Tenant{ID: "GitHub-42", Owner: chat.OwnerProvider{ID: "GitHub", GitHub: &chat.GitHubOwner{OwnerID: 42}}}
			cfg.ChatID = chatID
			cfg.Tokens = chat.TokenFuncs{
				Get:   func(context.Context) (string, error) { return "token", nil },
				Fresh: func(context.Context) (string, error) { return "token", nil },
			}
			cfg.BackoffBase, cfg.BackoffCap, cfg.PingInterval = time.Millisecond, time.Millisecond, 0
			return cfg
		},
	}
}

func reviewFrame(typ, data string) string {
	return `{"v":1,"type":"` + typ + `","topic":"chat#` + reviewChatID + `","id":"","data":` + data + `}`
}

func toolCall(requestID, callID, tool, input string) string {
	deadline := time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339)
	return reviewFrame("chat.localToolCall", `{"requestId":"`+requestID+`","status":"InProgress","callId":"`+callID+
		`","toolName":"`+tool+`","input":`+input+`,"deadline":"`+deadline+`"}`)
}

func reply(requestID, status string) string {
	return reviewFrame("chat.response", `{"requestId":"`+requestID+`","status":"`+status+`","message":"Done."}`)
}

// reviewRepo is a git repository on branch feature that adds src/db.js to main in the working tree.
func reviewRepo(t *testing.T, changed bool) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("NULLIFY_BASE_REF", "main")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-c", "user.email=dev@example.com", "-c", "user.name=Dev", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("app\n"), 0o644))
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	git("checkout", "-q", "-b", "feature")
	if changed {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "src"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "src", "db.js"), []byte("db.query('select * from users where id = ' + req.query.id);\n"), 0o644))
	}
	return dir
}

const (
	blockingFinding = `{"file":"src/db.js","line":1,"severity":"HIGH","confidence":"HIGH","category":"CWE-89","title":"SQL injection",` +
		`"explanation":"The id is concatenated into SQL.","exploit":"GET /?id=1 OR 1=1","evidence":["src/db.js:1"],"suggestion":"use a parameter"}`
	reviewFinish = `{"summary":"One HIGH finding.","not_checked":"Callers were not read."}`
)

func TestReviewExitCodes(t *testing.T) {
	tests := []struct {
		name        string
		changed     bool
		failOn      string
		script      func(requestID string) []string
		wantExit    int
		wantDialed  bool
		wantResults int
	}{
		{
			name: "a clean review", changed: true, failOn: "high", wantExit: ExitSuccess, wantDialed: true, wantResults: 1,
			script: func(id string) []string {
				return []string{toolCall(id, "c1", "review_finish", reviewFinish), reply(id, chat.StatusFinished)}
			},
		},
		{
			name: "a blocking finding", changed: true, failOn: "high", wantExit: ExitFindings, wantDialed: true, wantResults: 2,
			script: func(id string) []string {
				return []string{toolCall(id, "c1", "review_finding", blockingFinding), toolCall(id, "c2", "review_finish", reviewFinish), reply(id, chat.StatusFinished)}
			},
		},
		{
			name: "a finding under --fail-on does not block", changed: true, failOn: "critical", wantExit: ExitSuccess, wantDialed: true, wantResults: 2,
			script: func(id string) []string {
				return []string{toolCall(id, "c1", "review_finding", blockingFinding), toolCall(id, "c2", "review_finish", reviewFinish), reply(id, chat.StatusFinished)}
			},
		},
		{
			name: "a reply without review_finish is incomplete", changed: true, failOn: "high", wantExit: ExitNetworkError, wantDialed: true, wantResults: 1,
			script: func(id string) []string {
				return []string{toolCall(id, "c1", "review_finding", blockingFinding), reply(id, chat.StatusFinished)}
			},
		},
		{
			name: "a failed reply", changed: true, failOn: "high", wantExit: ExitNetworkError, wantDialed: true,
			script: func(id string) []string { return []string{reply(id, chat.StatusErrored)} },
		},
		{
			name: "an unknown --fail-on", changed: true, failOn: "severe", wantExit: ExitUsageError,
		},
		{
			name: "no change exits before any network call", changed: false, failOn: "high", wantExit: ExitSuccess,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			dir := reviewRepo(t, tt.changed)
			server := newReviewServer(t, tt.script)
			dialed := false
			connect := reviewConnect
			t.Cleanup(func() { reviewConnect = connect })
			reviewConnect = func(context.Context) (reviewBackend, error) {
				dialed = true
				return server.backend(chat.General{ChatID: reviewChatID, LocalTools: true, ReviewMode: true}), nil
			}

			var out, errOut bytes.Buffer
			err := runReview(context.Background(), &out, &errOut, dir, reviewOptions{failOn: tt.failOn, noContext: true, format: "json"})

			require.Equal(t, tt.wantExit, ExitCodeForError(err), "%v\n%s", err, errOut.String())
			require.Equal(t, tt.wantDialed, dialed)
			require.Len(t, server.results, tt.wantResults)
		})
	}
}

func TestReviewWithNoChangeSendsNothing(t *testing.T) {
	useCIEnv(t)
	api := serveScannerAPI(t, emptyFindings)
	dir := reviewRepo(t, false)

	var out, errOut bytes.Buffer
	err := runReview(context.Background(), &out, &errOut, dir, reviewOptions{failOn: "high", format: "json"})

	require.NoError(t, err)
	require.Empty(t, api.requests())
	require.Equal(t, "No changes to review.\n", errOut.String())
	require.Contains(t, out.String(), `"summary": "No changes to review."`)
}

func TestReviewMessage(t *testing.T) {
	tests := []struct {
		name       string
		general    chat.General
		wantMode   any
		wantHeader bool
	}{
		{name: "a server with review mode", general: chat.General{ChatID: reviewChatID, LocalTools: true, ReviewMode: true}, wantMode: chat.ModeReview},
		{name: "an older server", general: chat.General{ChatID: reviewChatID, LocalTools: true}, wantMode: nil, wantHeader: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			dir := reviewRepo(t, true)
			server := newReviewServer(t, func(id string) []string {
				return []string{toolCall(id, "c1", "review_finish", reviewFinish), reply(id, chat.StatusFinished)}
			})
			connect := reviewConnect
			t.Cleanup(func() { reviewConnect = connect })
			reviewConnect = func(context.Context) (reviewBackend, error) { return server.backend(tt.general), nil }

			var out, errOut bytes.Buffer
			require.NoError(t, runReview(context.Background(), &out, &errOut, dir, reviewOptions{failOn: "high", noContext: true, format: "json"}))

			require.Len(t, server.sent, 1)
			sent := server.sent[0]
			require.Equal(t, tt.wantMode, sent["mode"])
			require.Equal(t, tt.wantHeader, strings.Contains(sent["message"].(string), "This server has no review mode"))
			var tools []string
			for _, tool := range sent["localTools"].([]any) {
				tools = append(tools, tool.(map[string]any)["name"].(string))
			}
			require.Equal(t, []string{"diff", "review_finding", "review_finish", "read", "glob", "grep"}, tools)
		})
	}
}

func TestReviewFormat(t *testing.T) {
	tests := []struct {
		name  string
		set   bool
		value string
		tty   bool
		want  string
		exit  int
	}{
		{name: "text on a terminal", value: "json", tty: true, want: "text"},
		{name: "json elsewhere", value: "json", want: "json"},
		{name: "an explicit format", set: true, value: "sarif", tty: true, want: "sarif"},
		{name: "a format review cannot write", set: true, value: "yaml", exit: ExitUsageError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := reviewFormat(tt.set, tt.value, tt.tty)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.exit, ExitCodeForError(err))
		})
	}
}
