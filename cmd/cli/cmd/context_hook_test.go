package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRunSessionStartHookProducesCompactContextPack(t *testing.T) {
	origClient := sessionStartClientFactory
	origDetect := sessionStartRepoDetector
	t.Cleanup(func() {
		sessionStartClientFactory = origClient
		sessionStartRepoDetector = origDetect
	})

	sessionStartRepoDetector = func(context.Context, string) string { return "acme/payments" }
	sessionStartClientFactory = func(context.Context) (*api.Client, error) {
		return api.NewClient("acme.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(&http.Client{
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.Path {
				case "/admin/repositories":
					body = `{"repositories":[{"owner":"acme","repository":"payments","repositoryId":"repo-1","isEnrolled":true}]}`
				case "/context/repositories/repo-1":
					body = `{"repository":{"description":"Core billing and checkout service","projects":[{"name":"payments-api","languages":["Go"]}]}}`
				case "/context/repositories/repo-1/execution-recipes":
					body = `{"recipes":[{"name":"payments-api","verified":true,"buildCommand":"go build ./...","testCommand":"go test -race ./..."}]}`
				case "/context/memories/search":
					body = `{"results":[{"memory":{"id":"m1","content":"All billing endpoints require idempotency keys"}}]}`
				case "/admin/code-ownership":
					body = `{"team":"Payments","lead":"alice","slackChannel":"#payments","ticketProject":"PAY","owners":["@acme/payments"]}`
				case "/admin/findings":
					body = `{"findings":[{"id":"f1","severity":"HIGH","aiTitle":"SQL injection in ledger query","filePath":"ledger/query.go","startLine":88}],"total":1}`
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}),
		})), nil
	}

	pack, err := runSessionStartHook(context.Background(), t.TempDir())
	require.NoError(t, err)
	require.LessOrEqual(t, len(pack), maxContextPackBytes)
	require.Contains(t, pack, "## Nullify Context Pack (acme/payments)")
	require.Contains(t, pack, "Core billing and checkout service")
	require.Contains(t, pack, "go test -race ./...")
	require.Contains(t, pack, "All billing endpoints require idempotency keys")
	require.Contains(t, pack, "Team: Payments")
	require.Contains(t, pack, "#payments")
	require.Contains(t, pack, "SQL injection in ledger query")
	require.Contains(t, pack, "ledger/query.go:88")
}

func TestSessionStartHookFailOpenAndTimeout(t *testing.T) {
	origClient := sessionStartClientFactory
	origDetect := sessionStartRepoDetector
	t.Cleanup(func() {
		sessionStartClientFactory = origClient
		sessionStartRepoDetector = origDetect
	})

	t.Run("unauthenticated fails open", func(t *testing.T) {
		sessionStartRepoDetector = func(context.Context, string) string { return "acme/payments" }
		sessionStartClientFactory = func(context.Context) (*api.Client, error) {
			return nil, errors.New("not signed in")
		}
		pack, err := runSessionStartHook(context.Background(), t.TempDir())
		require.NoError(t, err)
		require.Empty(t, pack)
	})

	t.Run("slow backend respects timeout under 1.5s and fails open", func(t *testing.T) {
		sessionStartRepoDetector = func(context.Context, string) string { return "acme/payments" }
		sessionStartClientFactory = func(context.Context) (*api.Client, error) {
			return api.NewClient("acme.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(&http.Client{
				Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}),
			})), nil
		}
		start := time.Now()
		pack, err := runSessionStartHook(context.Background(), t.TempDir())
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Empty(t, pack)
		require.Less(t, elapsed, 2*time.Second)
	})
}

func TestSessionStartHookCLIEnvelopesAndAttach(t *testing.T) {
	origClient := sessionStartClientFactory
	origDetect := sessionStartRepoDetector
	t.Cleanup(func() {
		sessionStartClientFactory = origClient
		sessionStartRepoDetector = origDetect
	})

	sessionStartRepoDetector = func(context.Context, string) string { return "acme/api" }
	sessionStartClientFactory = func(context.Context) (*api.Client, error) {
		return api.NewClient("acme.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(&http.Client{
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/context/memories/search" {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"results":[{"memory":{"id":"m1","content":"Use structured logging"}}]}`)),
						Request:    r,
					}, nil
				}
				return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
			}),
		})), nil
	}

	parent := &cobra.Command{Use: "hooks"}
	attachContextHookCmd(parent)

	for _, format := range []string{"claude-code", "codex"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			parent.SetOut(&buf)
			parent.SetArgs([]string{"session-start", "--hook", format})
			require.NoError(t, parent.Execute())

			var envelope struct {
				HookSpecificOutput struct {
					HookEventName     string `json:"hookEventName"`
					AdditionalContext string `json:"additionalContext"`
				} `json:"hookSpecificOutput"`
			}
			require.NoError(t, json.Unmarshal(buf.Bytes(), &envelope))
			require.Equal(t, "SessionStart", envelope.HookSpecificOutput.HookEventName)
			require.Contains(t, envelope.HookSpecificOutput.AdditionalContext, "Use structured logging")
		})
	}
}

func TestSessionStartHookReadsTheProjectOfTheCall(t *testing.T) {
	origClient, origDetect := sessionStartClientFactory, sessionStartRepoDetector
	t.Cleanup(func() { sessionStartClientFactory, sessionStartRepoDetector = origClient, origDetect })
	sessionStartClientFactory = func(context.Context) (*api.Client, error) { return nil, nil }
	here := t.TempDir()
	t.Chdir(here)
	here, err := os.Getwd()
	require.NoError(t, err)

	tests := []struct {
		name, agent, input string
		args               []string
		want               string
	}{
		{name: "cursor", agent: "cursor", input: `{"workspace_roots":["/work/api"]}`, want: "/work/api"},
		{name: "antigravity", agent: "antigravity", input: `{"workspacePaths":["/work/api"]}`, want: "/work/api"},
		{name: "claude code", agent: "claude-code", input: `{"cwd":"/work/api"}`, want: "/work/api"},
		{name: "the flag wins", agent: "cursor", input: `{"workspace_roots":["/work/api"]}`, args: []string{"--dir", "/work/web"}, want: "/work/web"},
		{name: "a call with no project", agent: "cursor", input: `{}`, want: here},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			sessionStartRepoDetector = func(_ context.Context, dir string) string { got = dir; return "" }
			cmd := newContextHookCmd()
			cmd.SetIn(strings.NewReader(tt.input))
			cmd.SetArgs(append([]string{"--hook", tt.agent}, tt.args...))

			require.NoError(t, cmd.Execute())
			require.Equal(t, tt.want, got)
		})
	}
}

func TestHooksDoNotWaitForAnOpenStdin(t *testing.T) {
	origClient := sessionStartClientFactory
	t.Cleanup(func() { sessionStartClientFactory = origClient })
	sessionStartClientFactory = func(context.Context) (*api.Client, error) { return nil, nil }
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	in, out := io.Pipe()
	t.Cleanup(func() { _ = out.Close() })

	start := time.Now()
	session := newContextHookCmd()
	session.SetIn(in)
	session.SetErr(io.Discard)
	session.SetArgs([]string{"--hook", "cursor"})
	require.NoError(t, session.Execute())
	require.Less(t, time.Since(start), 5*time.Second)

	callIn, callOut := io.Pipe()
	t.Cleanup(func() { _ = callOut.Close() })
	go func() { _, _ = io.WriteString(callOut, `{"cwd":"/work/api"}`) }()
	open := &cobra.Command{}
	open.SetIn(callIn)
	call, err := readHookCall(t.Context(), open, agenthook.ClaudeCode)
	require.NoError(t, err)
	require.Equal(t, "/work/api", call.Cwd)

	stop := &cobra.Command{}
	stop.SetIn(in)
	_, err = readHookCall(ended, stop, agenthook.Cursor)
	require.ErrorIs(t, err, context.Canceled)
}

func TestTruncateBytesAndCanceledRepositoryDetection(t *testing.T) {
	big := strings.Repeat("a", 5000)
	trimmed := truncateBytes(big, maxContextPackBytes)
	require.LessOrEqual(t, len(trimmed), maxContextPackBytes)
	require.True(t, strings.HasSuffix(trimmed, "...[truncated]"))

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Empty(t, detectRepoFullNameInDir(canceledCtx, t.TempDir()))
}

func TestSessionStartHookStructuredOwnershipFallbackRecipeAndGroundRules(t *testing.T) {
	origClient := sessionStartClientFactory
	origDetect := sessionStartRepoDetector
	t.Cleanup(func() {
		sessionStartClientFactory = origClient
		sessionStartRepoDetector = origDetect
	})

	var memoryBody string
	sessionStartRepoDetector = func(context.Context, string) string { return "acme/payments" }
	sessionStartClientFactory = func(context.Context) (*api.Client, error) {
		return api.NewClient("acme.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(&http.Client{
			Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.Path {
				case "/admin/repositories":
					body = `{"repositories":[{"owner":"acme","repository":"payments","repositoryId":"repo-77","isEnrolled":true}]}`
				case "/context/repositories/repo-77":
					body = `{"repository":{"id":"repo-77","name":"acme/payments","projects":[{"id":"proj-1","name":"payments-api"}]}}`
				case "/context/repositories/repo-77/projects/proj-1/execution-recipe":
					body = `{"resolution":{"status":"resolved","trust":"verified","recipe":{"steps":[{"phase":"build","command":"go build ./..."},{"phase":"test","command":"go test ./..."}]}}}`
				case "/manager/groundrules":
					body = `{"groundRules":{"disablePRCreation":true}}`
				case "/context/memories/search":
					raw, _ := io.ReadAll(r.Body)
					memoryBody = string(raw)
					body = `{"results":[{"memory":{"id":"m1","content":"Always check tenant ID"}}]}`
				case "/admin/code-ownership":
					body = `{"team":"Payments","lead":{"name":"Alice Smith","username":"alice"},"owners":[{"name":"Bob Jones","username":"bob"}],"reviewers":[{"username":"carol"}],"slackChannel":"#payments"}`
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}),
		})), nil
	}

	pack, err := runSessionStartHook(context.Background(), t.TempDir())
	require.NoError(t, err)
	require.Contains(t, pack, "go build ./...")
	require.Contains(t, pack, "go test ./...")
	require.Contains(t, pack, "Automated PR creation is disabled")
	require.Contains(t, pack, "Always check tenant ID")
	require.Contains(t, pack, "Alice Smith (@alice)")
	require.Contains(t, pack, "Bob Jones (@bob)")
	require.Contains(t, pack, "@carol")
	require.Contains(t, memoryBody, `"repo:repo-77"`)
	require.Contains(t, memoryBody, `"repo:acme/payments"`)
}
