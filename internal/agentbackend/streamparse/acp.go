package streamparse

import (
	"encoding/json"
	"strings"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// UpdatesFromStream maps one print-mode update to ACP session updates. Text
// becomes an agent message chunk and a tool event becomes a tool call or a
// tool call update. A status or session update maps to nothing.
func UpdatesFromStream(u StreamUpdate) []agentwire.SessionUpdate {
	var out []agentwire.SessionUpdate
	if u.TextDelta != "" {
		out = append(out, agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateAgentMessage,
			Content:       &agentwire.ContentBlock{Type: "text", Text: u.TextDelta},
		})
	}
	if u.Tool == nil {
		return out
	}

	meta := &agentwire.UpdateMeta{Nullify: agentwire.UpdateNullify{ToolName: u.Tool.Name}}
	if !u.Tool.Done {
		var input json.RawMessage
		if len(u.Tool.Input) > 0 {
			input, _ = json.Marshal(u.Tool.Input)
		}
		return append(out, agentwire.SessionUpdate{
			SessionUpdate: agentwire.UpdateToolCall,
			ToolCallID:    u.Tool.ID,
			Title:         u.Tool.Name,
			Kind:          toolKind(u.Tool.Name),
			Status:        agentwire.ToolInProgress,
			RawInput:      input,
			Meta:          meta,
		})
	}

	status := agentwire.ToolCompleted
	if !u.Tool.Success {
		status = agentwire.ToolFailed
	}
	update := agentwire.SessionUpdate{
		SessionUpdate: agentwire.UpdateToolCallUpdate,
		ToolCallID:    u.Tool.ID,
		Status:        status,
		Meta:          meta,
	}
	if u.Tool.Summary != "" {
		update.ToolContent = []agentwire.ToolCallContent{{Type: "content", Content: &agentwire.ContentBlock{Type: "text", Text: u.Tool.Summary}}}
	}
	return append(out, update)
}

// toolKind maps a tool name to an ACP tool kind.
func toolKind(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "read") || strings.Contains(n, "view") || strings.Contains(n, "cat"):
		return agentwire.ToolKindRead
	case strings.Contains(n, "edit") || strings.Contains(n, "write") || strings.Contains(n, "patch"):
		return agentwire.ToolKindEdit
	case strings.Contains(n, "delete"):
		return agentwire.ToolKindDelete
	case strings.Contains(n, "grep") || strings.Contains(n, "glob") || strings.Contains(n, "search") || strings.Contains(n, "find"):
		return agentwire.ToolKindSearch
	case strings.Contains(n, "shell") || strings.Contains(n, "bash") || strings.Contains(n, "command") || strings.Contains(n, "terminal"):
		return agentwire.ToolKindExecute
	case strings.Contains(n, "fetch") || strings.Contains(n, "web"):
		return agentwire.ToolKindFetch
	default:
		return agentwire.ToolKindOther
	}
}
