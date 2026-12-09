package chat

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecode(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    Frame
		wantErr error
	}{
		{
			name:    "streaming response",
			fixture: "response_streaming.json",
			want:    ResponseFrame{RequestID: "01JREQ", Status: StatusInProgress, Message: "You have three critical"},
		},
		{
			name:    "finished response",
			fixture: "response_finished.json",
			want:    ResponseFrame{RequestID: "01JREQ", Status: StatusFinished, Message: "You have three critical findings.", MessageID: "m-1"},
		},
		{
			name:    "error that answers an approval",
			fixture: "error_action.json",
			want:    ErrorFrame{RequestID: "01JREQ", ActionID: "act-1", Status: StatusErrored, Message: "Could not approve"},
		},
		{
			name:    "local tool call",
			fixture: "local_tool_call.json",
			want: LocalToolCallFrame{
				RequestID: "01JREQ",
				Status:    StatusInProgress,
				CallID:    "01JCALL",
				ToolName:  "read",
				Input:     json.RawMessage(`{"path":"main.go"}`),
				Deadline:  "2026-12-06T10:10:00Z",
			},
		},
		{
			name:    "server tool result",
			fixture: "tool_result.json",
			want: ToolResultFrame{
				RequestID: "01JREQ", Status: StatusInProgress, TaskID: "t1", ToolName: "search_findings",
				DisplayName: "Search findings", Success: true, Summary: "Found 3 findings", DurationMs: 1200,
			},
		},
		{
			name:    "pending action",
			fixture: "pending_action.json",
			want: PendingActionFrame{
				RequestID: "01JREQ", Status: StatusInProgress, ActionID: "act-1", ToolName: "create_ticket",
				DisplayName: "Create ticket", Description: "Open a Jira ticket for the SQL injection",
				Params: map[string]any{"project": "SEC"}, Severity: "medium",
			},
		},
		{
			name:    "answer cards",
			fixture: "answer_cards.json",
			want: AnswerCardsFrame{RequestID: "01JREQ", Status: StatusInProgress, Cards: []AnswerCard{{
				Kind: "finding", Severity: "critical", Headline: "SQL injection in api/users.go", Options: []string{"Fix it"}, CTA: "Ask me to fix it",
			}}},
		},
		{
			name:    "oversized marker",
			fixture: "oversized.json",
			want:    OversizedFrame{OriginalType: "chat.toolCallResult", Bytes: 40000, Limit: 28672},
		},
		{
			name:    "unknown type is ignored",
			fixture: "unknown.json",
			want:    UnknownFrame{Type: "chat.somethingNew"},
		},
		{
			name:    "newer protocol",
			fixture: "future_version.json",
			wantErr: ErrProtocolVersion,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "frames", tt.fixture))
			require.NoError(t, err)
			var env Envelope
			require.NoError(t, json.Unmarshal(data, &env))

			got, err := Decode(env)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
