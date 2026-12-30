package agentsession

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api/models"
)

func TestTimeline(t *testing.T) {
	update := func(body string) models.EndpointsAgentSessionEvent {
		return event("e", agentwire.EventSessionUpdate, body)
	}
	steer := event("e", eventSteer, `{"controlId":"c1","message":"also add a test"}`)
	ada := "Ada"
	steer.Actor = &models.RuneventsEventActor{Name: &ada}
	unnamed := steer
	unnamed.Actor = &models.RuneventsEventActor{UserID: "u2"}
	lines := strings.TrimSuffix(strings.Repeat("row\\n", maxToolLines+5), "\\n")

	tests := []struct {
		name   string
		events []models.EndpointsAgentSessionEvent
		want   string
	}{
		{name: "a message in parts is one line", events: []models.EndpointsAgentSessionEvent{
			update(`{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Hel"}}`), update(`{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"lo"}}`),
		}, want: "agent> Hello\n"},
		{name: "a message of a person is shown once", events: []models.EndpointsAgentSessionEvent{
			steer, update(`{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"also add a test"},"_meta":{"nullify":{"input_id":"c1"}}}`),
		}, want: "Ada> also add a test\n"},
		{name: "a message of a person with no name is not called yours", events: []models.EndpointsAgentSessionEvent{unnamed}, want: "a person> also add a test\n"},
		{name: "a tool call", events: []models.EndpointsAgentSessionEvent{
			update(`{"sessionUpdate":"tool_call","toolCallId":"t","title":"go test","status":"in_progress","_meta":{"nullify":{"tool_name":"Bash"}}}`),
			update(`{"sessionUpdate":"tool_call_update","toolCallId":"t","status":"completed","rawOutput":"ok"}`),
		}, want: "tool> Bash  go test\ntool> Bash  go test: done\n    ok\n"},
		{name: "long output is cut and says so", events: []models.EndpointsAgentSessionEvent{
			update(`{"sessionUpdate":"tool_call","toolCallId":"t","title":"ls","status":"failed","rawOutput":"` + lines + `"}`),
		}, want: "tool> ls\ntool> ls: failed\n" + strings.Repeat("    row\n", maxToolLines) + "    ... 5 more lines (--json shows everything)\n"},
		{name: "nothing of the session reaches the terminal as a control", events: []models.EndpointsAgentSessionEvent{
			update(`{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"a\u001b]52;c;ZQ==\u0007b\u001b[2J\u009b6n\u202ec"}}`),
			update(`{"sessionUpdate":"tool_call","toolCallId":"t","title":"\u001b[31mx\nnullify> approved","status":"completed","rawOutput":"\u001b[6n\rok"}`),
			event("e", agentwire.EventError, `{"message":"bad\u001b[1A\u001b[2K"}`),
		}, want: "agent> ab6nc\ntool> x nullify> approved\ntool> x nullify> approved: done\n    ok\nerror> bad\n"},
		{name: "an unknown event", events: []models.EndpointsAgentSessionEvent{event("e", "new.kind", `{"x":1}`), update(`"text"`)}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			timeline := NewTimeline(&out)
			require.NoError(t, timeline.Add(tt.events))
			require.NoError(t, timeline.Close())
			require.NotRegexp(t, "[\x00-\x09\x0b-\x1f\x7f\u0080-\u009f\u202a-\u202e]", out.String())
			require.Equal(t, tt.want, out.String())
		})
	}
}

func TestTimelinePlanProgress(t *testing.T) {
	var out bytes.Buffer
	timeline := NewTimeline(&out)
	for _, body := range []string{
		`{"sessionUpdate":"plan","entries":[{"content":"Read","status":"in_progress"},{"content":"Test","status":"pending"}]}`,
		`{"sessionUpdate":"plan","entries":[{"content":"Read","status":"completed"},{"content":"Test","status":"pending"}]}`,
		`{"sessionUpdate":"plan","entries":[{"content":"Read","status":"completed"},{"content":"Test","status":"pending"}]}`,
		`{"sessionUpdate":"plan","entries":[{"content":"Read","status":"completed"},{"content":"Build","status":"in_progress"}]}`,
		`{"sessionUpdate":"plan","entries":[]}`,
	} {
		require.NoError(t, timeline.Add([]models.EndpointsAgentSessionEvent{event("e", agentwire.EventSessionUpdate, body)}))
	}
	require.NoError(t, timeline.Close())
	require.Equal(t, "plan>\n    [>] Read\n    [ ] Test\nplan> [x] Read\nplan>\n    [x] Read\n    [>] Build\nplan> cleared\n", out.String())
}
