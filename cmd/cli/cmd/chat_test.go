package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestReadPrintPrompt(t *testing.T) {
	tests := []struct {
		name     string
		flag     string
		stdin    string
		want     string
		wantCode int
	}{
		{name: "prompt from the flag", flag: "what are my critical findings?", want: "what are my critical findings?"},
		{name: "prompt from standard input", flag: "-", stdin: "summarise\nthe pentest", want: "summarise\nthe pentest"},
		{name: "empty prompt", flag: "  ", wantCode: ExitUsageError},
		{name: "empty standard input", flag: "-", wantCode: ExitUsageError},
		{name: "standard input over the limit", flag: "-", stdin: strings.Repeat("a", maxPromptBytes+1), wantCode: ExitUsageError},
		{name: "standard input at the limit", flag: "-", stdin: strings.Repeat("a", maxPromptBytes), want: strings.Repeat("a", maxPromptBytes)},
		{name: "standard input over the 64 KiB that Nullify accepts", flag: "-", stdin: strings.Repeat("a", 64<<10+1), wantCode: ExitUsageError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readPrintPrompt(tt.flag, strings.NewReader(tt.stdin))

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantCode, ExitCodeForError(err))
		})
	}
}

func TestChatExitError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "handshake refused", err: fmt.Errorf("open: %w", chat.ErrHandshakeRefused), want: ExitAuthError},
		{name: "chat refused", err: chat.ErrChatRefused, want: ExitAuthError},
		{name: "api 403", err: &client.APIError{StatusCode: 403}, want: ExitAuthError},
		{name: "api 500", err: fmt.Errorf("open your Nullify chat: %w", &client.APIError{StatusCode: 500}), want: ExitNetworkError},
		{name: "api 429", err: &client.APIError{StatusCode: 429}, want: ExitNetworkError},
		{name: "api 404", err: &client.APIError{StatusCode: 404}, want: 1},
		{name: "message too large", err: fmt.Errorf("send message: %w", chat.ErrMessageTooLarge), want: ExitUsageError},
		{name: "newer protocol", err: chat.ErrProtocolVersion, want: 1},
		{name: "unreadable response", err: chat.ErrUnexpectedResponse, want: 1},
		{name: "no update for the stall limit", err: chat.ErrReplyStalled, want: 1},
		{name: "no reply within the turn limit", err: chat.ErrNoReply, want: 1},
		{name: "connection dropped", err: chat.ErrConnectionDropped, want: ExitNetworkError},
		{name: "reconnects exhausted", err: chat.ErrReconnectsExhausted, want: ExitNetworkError},
		{name: "dial failure", err: errors.New("dial tcp: no route to host"), want: ExitNetworkError},
		{name: "stopped by the user", err: context.Canceled, want: 1},
		{name: "already coded", err: usageError("bad"), want: ExitUsageError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ExitCodeForError(chatExitError(tt.err)))
		})
	}
}

func TestRootWithoutATerminal(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no flags prints help", args: nil},
		{name: "resume needs a terminal", args: []string{"--resume", "01JCHAT"}, wantCode: ExitUsageError},
		{name: "continue needs a terminal", args: []string{"--continue"}, wantCode: ExitUsageError},
		{name: "permission mode needs a terminal", args: []string{"--permission-mode", "plan"}, wantCode: ExitUsageError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TERM", "dumb")
			cmd := &cobra.Command{Use: "nullify"}
			cmd.SetOut(io.Discard)
			bindChatFlags(cmd.Flags(), &chatOptions{})
			require.NoError(t, cmd.Flags().Parse(tt.args))

			err := runRoot(cmd, nil)

			require.Equal(t, tt.wantCode, ExitCodeForError(err))
		})
	}
}

func TestRootOpensChat(t *testing.T) {
	tests := []struct {
		name     string
		terminal bool
		ci       string
		want     bool
	}{
		{name: "a terminal outside CI", terminal: true, want: true},
		{name: "a terminal that a CI runner gives the job", terminal: true, ci: "true"},
		{name: "a terminal in a CI job that sets CI to 1", terminal: true, ci: "1"},
		{name: "no terminal", ci: ""},
		{name: "a terminal with CI set to false", terminal: true, ci: "false", want: true},
		{name: "a terminal with CI set to FALSE", terminal: true, ci: "FALSE", want: true},
		{name: "a terminal with CI set to 0", terminal: true, ci: "0", want: true},
		{name: "a terminal with CI set to yes", terminal: true, ci: "yes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, rootOpensChat(tt.terminal, tt.ci))
		})
	}
}

func TestPermissionModeFlag(t *testing.T) {
	acceptEdits := `{"permissions":{"defaultMode":"acceptEdits"}}`
	tests := []struct {
		name     string
		args     []string
		settings string
		wantMode permissions.Mode
		wantErr  int
	}{
		{name: "without the flag the settings choose the mode", settings: acceptEdits, wantMode: permissions.ModeAcceptEdits},
		{name: "the flag beats the settings", args: []string{"--permission-mode", "plan"}, settings: acceptEdits, wantMode: permissions.ModePlan},
		{name: "default from the flag beats the settings", args: []string{"--permission-mode", "default"}, settings: acceptEdits,
			wantMode: permissions.ModeDefault},
		{name: "without the flag or a setting the mode is default", settings: `{}`, wantMode: permissions.ModeDefault},
		{name: "an unknown mode is a usage error", args: []string{"--permission-mode", "bypassPermissions"}, settings: `{}`,
			wantMode: permissions.ModeDefault, wantErr: ExitUsageError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, cwd := t.TempDir(), t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("NULLIFY_TOKEN", "")
			t.Setenv("GITHUB_ACTIONS", "")
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "settings.json"), []byte(tt.settings), 0o600))
			cmd := &cobra.Command{Use: "nullify"}
			opts := chatOptions{}
			bindChatFlags(cmd.Flags(), &opts)
			require.NoError(t, cmd.Flags().Parse(tt.args))

			mode, err := chatMode(opts.permissionMode)
			local := prepareLocalTools(context.Background(), chat.General{LocalTools: true}, "", cwd, mode, true)

			require.Equal(t, tt.wantErr, ExitCodeForError(err))
			require.Equal(t, tt.wantMode, local.mode())
		})
	}
}

func TestLocalToolsOffReasonIsSafeToPrint(t *testing.T) {
	tests := []struct {
		name     string
		settings string
		want     string
	}{
		{name: "a rule with a terminal escape that does not compile",
			settings: `{"permissions":{"allow":["Bash(x \u001b]52;c;aGk=\u0007 ; y)"]}}`,
			want:     "your permission settings could not be read: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, cwd := t.TempDir(), t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("NULLIFY_TOKEN", "")
			t.Setenv("GITHUB_ACTIONS", "")
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "settings.json"), []byte(tt.settings), 0o600))

			local := prepareLocalTools(context.Background(), chat.General{LocalTools: true}, "", cwd, "", true)

			require.True(t, strings.HasPrefix(local.offReason, tt.want), local.offReason)
			require.Equal(t, chat.SafeLine(local.offReason), local.offReason)
			require.NotContains(t, local.offReason, "\x1b")
		})
	}
}

func TestChooseChat(t *testing.T) {
	general := chat.General{ChatID: "01JGENERAL"}
	newChats := chat.General{ChatID: "01JGENERAL", NewChats: true}
	tests := []struct {
		name         string
		general      chat.General
		opts         chatOptions
		recent       []string
		sessions     string
		want         openedChat
		wantRequests []string
		wantCode     int
	}{
		{name: "a new run starts a new chat", general: newChats, want: openedChat{id: "01JNEW", created: true},
			wantRequests: []string{"POST /manager/chat/sessions"}},
		{name: "a server that cannot start a chat gives the general chat with a note", general: general,
			want: openedChat{id: "01JGENERAL", note: "This Nullify server cannot start a separate chat, so Nullify uses your general chat."}},
		{name: "continue opens the last chat in this folder", general: newChats, opts: chatOptions{continueChat: true},
			recent: []string{"01JLAST", "01JOLDER"}, want: openedChat{id: "01JLAST", resumed: true}},
		{name: "continue with no chat in this folder starts a new chat, not a chat of another folder", general: newChats,
			opts: chatOptions{continueChat: true}, sessions: `{"sessions":[{"id":"01JRECENT"}]}`,
			want:         openedChat{id: "01JNEW", note: "No earlier chat in this folder, so Nullify starts a new one.", created: true},
			wantRequests: []string{"POST /manager/chat/sessions"}},
		{name: "resume opens that chat", general: newChats, opts: chatOptions{resume: "01JCHAT"}, want: openedChat{id: "01JCHAT", resumed: true}},
		{name: "a resume id that leaves its path is refused", general: newChats, opts: chatOptions{resume: "../general"}, wantCode: ExitUsageError},
		{name: "resume and continue together are refused", general: newChats, opts: chatOptions{resume: "01JCHAT", continueChat: true},
			wantCode: ExitUsageError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				body := map[string]string{http.MethodPost: `{"chatId":"01JNEW"}`, http.MethodGet: tt.sessions}[r.Method]
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			rest := &chat.REST{BaseURL: srv.URL, HTTPClient: srv.Client()}
			recent := chat.NewRecentChats(t.TempDir(), time.Now)
			for i := len(tt.recent) - 1; i >= 0; i-- {
				require.NoError(t, recent.Record("/work/payments", tt.recent[i]))
			}

			got, err := chooseChat(context.Background(), rest, tt.general, recent, "/work/payments", tt.opts)

			require.Equal(t, tt.wantCode, ExitCodeForError(err))
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantRequests, requests)
		})
	}
}

func TestPrintInstructions(t *testing.T) {
	const (
		notSent = "The project instructions were not sent: the prompt leaves no room for them."
		rules   = "Run go test ./... before you finish."
	)
	tests := []struct {
		name        string
		files       map[string]string
		prompt      string
		limit       int
		wantRules   bool
		wantNotices []string
	}{
		{name: "a short prompt takes the instructions", files: map[string]string{"NULLIFY.md": rules}, prompt: "hi", limit: chat.MaxMessageBytes, wantRules: true},
		{name: "a prompt without room for them gives notice", files: map[string]string{"NULLIFY.md": rules}, prompt: strings.Repeat("p", chat.MaxMessageBytes-10), limit: chat.MaxMessageBytes, wantNotices: []string{notSent}},
		{name: "a backend without the limit of hosted Nullify takes both", files: map[string]string{"NULLIFY.md": rules}, prompt: strings.Repeat("p", chat.MaxMessageBytes-10), limit: math.MaxInt, wantRules: true},
		{name: "a long prompt with no instructions gives no notice", prompt: strings.Repeat("p", chat.MaxMessageBytes-10), limit: chat.MaxMessageBytes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				require.ErrorIs(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600), nil)
			}
			var notices []string

			block := printInstructions(dir, dir, tt.prompt, tt.limit, func(line string) { notices = append(notices, line) })

			require.Equal(t, tt.wantRules, strings.Contains(block, rules))
			require.Equal(t, tt.wantNotices, notices)
		})
	}
}

func TestPrintMessage(t *testing.T) {
	repo := chat.Repo{Root: "/work/payments", Remote: "github.com/acme/payments", Branch: "main"}
	tests := []struct {
		name       string
		general    chat.General
		repo       chat.Repo
		memory     string
		wantRepo   *chat.LocalRepository
		wantText   string
		wantPrompt string
	}{
		{name: "a server with local tools and review mode gets the repository in its own field", general: chat.General{LocalTools: true, ReviewMode: true}, repo: repo,
			wantRepo: &chat.LocalRepository{Remote: "github.com/acme/payments", Branch: "main"}, wantText: "hi",
			wantPrompt: "Terminal session in the Nullify CLI. Local tools are off in this session: you cannot read or change files on the user's computer. os=" + runtime.GOOS + "; cwd=/work/payments"},
		{name: "a server with local tools but no review mode keeps the repository in the prompt", general: chat.General{LocalTools: true}, repo: repo, wantText: "hi",
			wantPrompt: "Terminal session in the Nullify CLI. Local tools are off in this session: you cannot read or change files on the user's computer. os=" + runtime.GOOS + "; repo=github.com/acme/payments branch=main; cwd=/work/payments"},
		{name: "an older server gets no repository field", general: chat.General{}, repo: repo, wantText: "hi",
			wantPrompt: "Terminal session in the Nullify CLI. Local tools are off in this session: you cannot read or change files on the user's computer. os=" + runtime.GOOS + "; repo=github.com/acme/payments branch=main; cwd=/work/payments"},
		{name: "a folder without a remote gets no repository field", general: chat.General{LocalTools: true, ReviewMode: true}, repo: chat.Repo{Root: "/work/payments"}, wantText: "hi",
			wantPrompt: "Terminal session in the Nullify CLI. Local tools are off in this session: you cannot read or change files on the user's computer. os=" + runtime.GOOS + "; cwd=/work/payments"},
		{name: "project instructions come before the prompt", general: chat.General{LocalTools: true, ReviewMode: true}, memory: "<project-instructions>x</project-instructions>",
			wantText:   "<project-instructions>x</project-instructions>\n\nhi",
			wantPrompt: "Terminal session in the Nullify CLI. Local tools are off in this session: you cannot read or change files on the user's computer. os=" + runtime.GOOS + "; cwd=/work/payments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := printMessage(tt.general, localSetup{}, tt.repo, "/work/payments", "hi", tt.memory)

			require.Equal(t, tt.wantRepo, got.LocalRepository)
			require.Equal(t, tt.wantText, got.Text)
			require.Equal(t, tt.wantPrompt, got.ExtraSystemPrompt)
			require.Empty(t, got.Mode)
			require.Nil(t, got.LocalTools)
		})
	}
}

func TestOnNewChatIfPruned(t *testing.T) {
	network := errors.New("dial tcp: connection refused")
	noChat := errors.New("start a new Nullify chat: HTTP 500")
	tests := []struct {
		name      string
		opened    openedChat
		refused   map[string]error
		startErr  error
		wantRuns  []string
		wantChat  string
		wantErr   error
		wantStart int
	}{
		{name: "a new chat that is gone is replaced once", opened: openedChat{id: "c1", created: true},
			refused: map[string]error{"c1": chat.ErrChatRefused}, wantRuns: []string{"c1", "c2"}, wantChat: "c2", wantStart: 1},
		{name: "a replacement that is gone too is not replaced again", opened: openedChat{id: "c1", created: true},
			refused: map[string]error{"c1": chat.ErrChatRefused, "c2": chat.ErrChatRefused}, wantRuns: []string{"c1", "c2"}, wantChat: "c2",
			wantErr: chat.ErrChatRefused, wantStart: 1},
		{name: "a resumed chat that is refused is not replaced", opened: openedChat{id: "c1", resumed: true},
			refused: map[string]error{"c1": chat.ErrChatRefused}, wantRuns: []string{"c1"}, wantChat: "c1", wantErr: chat.ErrChatRefused},
		{name: "a network failure does not start a chat", opened: openedChat{id: "c1", created: true},
			refused: map[string]error{"c1": network}, wantRuns: []string{"c1"}, wantChat: "c1", wantErr: network},
		{name: "a new chat that opens is used", opened: openedChat{id: "c1", created: true}, wantRuns: []string{"c1"}, wantChat: "c1"},
		{name: "a replacement that cannot start returns why", opened: openedChat{id: "c1", created: true},
			refused: map[string]error{"c1": chat.ErrChatRefused}, startErr: noChat, wantRuns: []string{"c1"}, wantChat: "c1",
			wantErr: noChat, wantStart: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var runs []string
			starts := 0
			run := func(o openedChat) (*chat.Session, error) {
				runs = append(runs, o.id)
				return nil, tt.refused[o.id]
			}
			start := func(context.Context) (openedChat, error) {
				starts++
				return openedChat{id: "c2", created: true}, tt.startErr
			}

			_, got, err := onNewChatIfPruned(context.Background(), tt.opened, run, openRefused, start)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantRuns, runs)
			require.Equal(t, tt.wantChat, got.id)
			require.Equal(t, tt.wantStart, starts)
		})
	}
}

func TestChatGone(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   bool
	}{
		{name: "a deleted chat", status: http.StatusNotFound, want: true},
		{name: "a chat that is not the user's", status: http.StatusForbidden, want: true},
		{name: "a chat that exists", status: http.StatusOK},
		{name: "a server failure", status: http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, "/manager/chat/sessions/c1/history", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, `{"messages":[]}`)
			}))
			t.Cleanup(srv.Close)
			rest := &chat.REST{BaseURL: srv.URL, HTTPClient: srv.Client()}

			require.Equal(t, tt.want, chatGone(context.Background(), rest, "c1"))
		})
	}
}

func TestChatContinuesThroughFolderAlias(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows can require elevated privileges to create symlinks")
	}
	for _, tt := range []struct {
		name, folder string
	}{
		{"standalone folder", "scratch"},
		{"subdirectory of a repository", "project/src"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			dir := filepath.Join(base, tt.folder)
			require.NoError(t, os.MkdirAll(dir, 0700))
			require.NoError(t, os.MkdirAll(filepath.Join(base, "project", ".git"), 0700))
			alias := filepath.Join(base, "link")
			require.NoError(t, os.Symlink(dir, alias))
			recent := chat.NewRecentChats(base, time.Now)
			require.NoError(t, recent.Record(chatFolder(chat.ReadRepo(dir), dir), "previous"))
			t.Chdir(alias)
			t.Setenv("PWD", alias)

			cwd, err := chatWorkingDir()
			require.NoError(t, err)
			require.Equal(t, dir, cwd)
			chosen, err := chooseChat(t.Context(), nil, chat.General{ChatID: "other"}, recent, chatFolder(chat.ReadRepo(cwd), cwd), chatOptions{continueChat: true})
			require.NoError(t, err)
			require.Equal(t, openedChat{id: "previous", resumed: true}, chosen)
		})
	}
}
