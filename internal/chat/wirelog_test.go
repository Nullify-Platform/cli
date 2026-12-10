package chat

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/logger"
)

func TestDebugLogShowsTheWireWithoutSecrets(t *testing.T) {
	failure := frame("chat.error", `{"status":"Errored","message":"Nullify could not answer this message."}`)
	tests := []struct {
		name        string
		level       string
		wantLines   []string
		wantMissing []string
	}{
		{
			name:  "debug",
			level: "debug",
			wantLines: []string{
				"chat wire: dial", "/broadcast?tenantId=GitHub-42",
				"chat wire: subscribe", `"chatId": "01JCHAT"`,
				"chat wire: send", `"action": "sendMessage"`, `"requestId": "r1"`, `"messageBytes": 20`, `"localRepository": "github.com/acme/api"`,
				"chat wire: frame", `"type": "subscription.cursor"`, `"type": "chat.error"`, `"topic": "chat#01JCHAT"`, `"status": "Errored"`,
				`"action": "cancelTurn"`,
			},
			wantMissing: []string{"old/token", "old%2Ftoken", "access_token", "secret question", "Terminal session", "could not answer"},
		},
		{
			name:        "info",
			level:       "info",
			wantMissing: []string{"chat wire", "old/token", "old%2Ftoken", "secret question"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chat.log")
			ctx, err := logger.ConfigureFileLogger(context.Background(), tt.level, path)
			require.NoError(t, err)
			ws := newWSServer(t, turnAttempt(wsReply{frames: []string{failure}}))
			sess, err := Open(ctx, ws.config(testTokens))
			require.NoError(t, err)

			_, err = RunTurn(ctx, sess, newResultServer(t, nil).rest(), Turn{
				ChatID: testChatID,
				Message: Message{RequestID: "r1", Text: "the secret question?", ExtraSystemPrompt: "Terminal session.",
					LocalRepository: &LocalRepository{Remote: "github.com/acme/api", Branch: "main"}},
				Now:        time.Now,
				CancelWait: 50 * time.Millisecond,
				StallLimit: time.Minute,
				TurnLimit:  time.Minute,
			})
			require.NoError(t, err)
			require.NoError(t, sess.CancelTurn(ctx, "r1"))
			sess.Close()
			logger.Close(ctx)

			data, err := os.ReadFile(path)
			require.NoError(t, err)
			for _, want := range tt.wantLines {
				require.Contains(t, string(data), want)
			}
			for _, missing := range tt.wantMissing {
				require.NotContains(t, string(data), missing)
			}
		})
	}
}
