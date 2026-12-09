package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			local := prepareLocalTools(context.Background(), chat.General{LocalTools: true}, cwd, mode, true)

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

			local := prepareLocalTools(context.Background(), chat.General{LocalTools: true}, cwd, "", true)

			require.True(t, strings.HasPrefix(local.offReason, tt.want), local.offReason)
			require.Equal(t, chat.SafeLine(local.offReason), local.offReason)
			require.NotContains(t, local.offReason, "\x1b")
		})
	}
}

func TestResumeChatID(t *testing.T) {
	general := chat.General{ChatID: "01JGENERAL"}
	tests := []struct {
		name     string
		resume   string
		want     string
		wantCode int
	}{
		{name: "no flag opens the general chat", want: "01JGENERAL"},
		{name: "a chat id", resume: "01JCHAT", want: "01JCHAT"},
		{name: "a path is refused", resume: "../general", wantCode: ExitUsageError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resumeChatID(general, tt.resume)

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantCode, ExitCodeForError(err))
		})
	}
}
