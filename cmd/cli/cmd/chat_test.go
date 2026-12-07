package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/client"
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
