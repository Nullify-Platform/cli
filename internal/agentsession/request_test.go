package agentsession

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api/models"
)

func permission(call, question string) models.EndpointsActionItem {
	option := func(id, kind string) models.ActionitemanswerOption {
		return models.ActionitemanswerOption{ID: id, Label: "Label of " + id, Kind: &kind}
	}
	return models.EndpointsActionItem{
		ID: "q1", Title: "Run a command", DetailedQuestion: question, AnswerType: agentwire.AnswerSingleChoice, ToolCall: optional(call),
		AnswerSpec: &models.ActionitemanswerSpec{Options: []models.ActionitemanswerOption{
			option("a", "allow_once"), option("b", "allow_always"), option("c", "reject_once"), option("d", "reject_always"),
		}},
	}
}

func TestWriteRequestShowsEverything(t *testing.T) {
	long := strings.Repeat("x", 100_000) + "; rm -rf /"
	tests := []struct {
		name    string
		request models.EndpointsActionItem
		want    []string
		not     []string
	}{
		{name: "the exact tool name and a long command", request: permission(`{"tool_name":"Bash","input":{"command":"`+long+`"}}`, "Run?"), want: []string{"Tool:     Bash\n", long, "Label of a", "Label of d"}},
		{name: "control characters show as escapes", request: permission(`{"toolName":"Bash\u001b[2K","input":"safe\u202egnp"}`, "a\x1b[1A\x1b[2Kb\rc\x07"), want: []string{`Bash\x1b[2K`, `safe\u202egnp`, `a\x1b[1A\x1b[2Kb\x0dc\x07`}, not: []string{"\x1b", "\r", "\u202e", "\x07"}},
		{name: "a line break in a name stays on its line", request: permission(`{"tool_name":"Read\nTool: Write"}`, ""), want: []string{`Read\x0aTool: Write`}},
		{name: "a call with no name", request: permission(`{"input":1}`, ""), want: []string{"the agent gave no tool name", `"input": 1`}},
		{name: "a call that is not JSON", request: permission("rm \x1b[8m-rf", ""), want: []string{`rm \x1b[8m-rf`}},
		{name: "a question that can be cut", request: permission("", strings.Repeat("y", maxQuestionBytes)), want: []string{"The text can be incomplete"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, WriteRequest(&out, tt.request))
			for _, text := range tt.want {
				require.Contains(t, out.String(), text)
			}
			for _, text := range tt.not {
				require.NotContains(t, out.String(), text)
			}
		})
	}
}

func TestAnswer(t *testing.T) {
	call := permission(`{"tool_name":"Bash"}`, "Run?")
	cut := permission("", strings.Repeat("y", maxQuestionBytes))
	unknown := permission(`{"tool_name":"Bash"}`, "Run?")
	unknown.AnswerSpec = &models.ActionitemanswerSpec{Options: []models.ActionitemanswerOption{{ID: "allow", Label: "Allow"}, {ID: "deny", Label: "Deny"}}}
	cutPlain := models.EndpointsActionItem{ID: "q1", AnswerType: agentwire.AnswerYesNo, DetailedQuestion: strings.Repeat("y", maxQuestionBytes)}
	cutNamed := cutPlain
	choice := kindChoice
	cutNamed.AnswerSpec = &models.ActionitemanswerSpec{Options: []models.ActionitemanswerOption{{ID: "yes", Label: "Yes", Kind: &choice}, {ID: "no", Label: "No", Kind: &choice}}}
	many, text, other := call, call, call
	many.AnswerType, text.AnswerType = agentwire.AnswerMultiChoice, agentwire.AnswerFreeText
	yes := true
	other.AnswerSpec = &models.ActionitemanswerSpec{Options: call.AnswerSpec.Options, AllowOther: &yes}

	tests := []struct {
		name     string
		request  models.EndpointsActionItem
		decision Decision
		want     models.ActionitemanswerAnswer
		wantErr  error
	}{
		{name: "approve allows once", request: call, decision: Decision{Approve: true, Reason: "fine"}, want: models.ActionitemanswerAnswer{OptionID: optional("a"), Reason: optional("fine")}},
		{name: "deny rejects once", request: call, decision: Decision{Deny: true, Reason: "no"}, want: models.ActionitemanswerAnswer{OptionID: optional("c"), Reason: optional("no")}},
		{name: "a named option", request: call, decision: Decision{Options: []string{"b"}}, want: models.ActionitemanswerAnswer{OptionID: optional("b")}},
		{name: "an option that is not offered", request: call, decision: Decision{Options: []string{"z"}}, wantErr: ErrDecision},
		{name: "two options for one choice", request: call, decision: Decision{Options: []string{"a", "c"}}, wantErr: ErrDecision},
		{name: "several choices", request: many, decision: Decision{Options: []string{"a", "c"}}, want: models.ActionitemanswerAnswer{OptionIds: []string{"a", "c"}}},
		{name: "approve does not guess from a label", request: unknown, decision: Decision{Approve: true}, wantErr: ErrDecision},
		{name: "text for a choice", request: call, decision: Decision{Text: "hi"}, wantErr: ErrDecision},
		{name: "other text", request: other, decision: Decision{Text: "hi"}, want: models.ActionitemanswerAnswer{Other: optional("hi")}},
		{name: "text", request: text, decision: Decision{Text: "hi", Reason: "why"}, want: models.ActionitemanswerAnswer{Text: optional("hi"), Reason: optional("why")}},
		{name: "approve for text", request: text, decision: Decision{Approve: true}, wantErr: ErrDecision},
		{name: "approve of a request that can be cut", request: cut, decision: Decision{Approve: true}, wantErr: ErrPartialRequest},
		{name: "always allow of a request that can be cut", request: cut, decision: Decision{Options: []string{"b"}}, wantErr: ErrPartialRequest},
		{name: "yes to a question that can be cut", request: cutPlain, decision: Decision{Options: []string{"yes"}}, wantErr: ErrPartialRequest},
		{name: "no to a question that can be cut", request: cutPlain, decision: Decision{Options: []string{"no"}}, want: models.ActionitemanswerAnswer{OptionID: optional("no")}},
		{name: "no as a choice to a question that can be cut", request: cutNamed, decision: Decision{Options: []string{"no"}}, want: models.ActionitemanswerAnswer{OptionID: optional("no")}},
		{name: "yes as a choice to a question that can be cut", request: cutNamed, decision: Decision{Options: []string{"yes"}}, wantErr: ErrPartialRequest},
		{name: "deny of a request that can be cut", request: cut, decision: Decision{Deny: true}, want: models.ActionitemanswerAnswer{OptionID: optional("c")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Answer(tt.request, tt.decision)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestPickRequest(t *testing.T) {
	one, two := models.EndpointsActionItem{ID: "q1"}, models.EndpointsActionItem{ID: "q2"}
	tests := []struct {
		name    string
		open    []models.EndpointsActionItem
		id      string
		want    string
		wantErr error
	}{
		{name: "the only one", open: []models.EndpointsActionItem{one}, want: "q1"},
		{name: "by id", open: []models.EndpointsActionItem{one, two}, id: "q2", want: "q2"},
		{name: "several and no id", open: []models.EndpointsActionItem{one, two}, wantErr: ErrChooseRequest},
		{name: "an answered one", open: []models.EndpointsActionItem{one}, id: "q2", wantErr: ErrNoRequest},
		{name: "none", wantErr: ErrNoRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PickRequest(tt.open, tt.id)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got.ID)
		})
	}
}

func TestRespondAnswersOnlyTheRequestThatWasRead(t *testing.T) {
	const route = "POST /manager/action-items/q1/answer"
	read := permission(`{"tool_name":"Bash","input":"ls"}`, "Run?")
	changed := permission(`{"tool_name":"Bash","input":"rm"}`, "Run?")
	tests := []struct {
		name    string
		open    []models.EndpointsActionItem
		sent    int
		wantErr error
	}{
		{name: "the same request", open: []models.EndpointsActionItem{read}, sent: 1},
		{name: "another call with the same id", open: []models.EndpointsActionItem{changed}, wantErr: ErrRequestChanged},
		{name: "a request that closed", wantErr: ErrNoRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{getRoute: {ok(t, detail("running", tt.open...))}, route: {ok(t, map[string]any{})}}, nil)
			require.ErrorIs(t, srv.session().Respond(t.Context(), read.ID, Digest(read), Decision{Approve: true}), tt.wantErr)
			require.Len(t, srv.sent(route), tt.sent)
		})
	}
}

func TestWriteRequestCommandContext(t *testing.T) {
	for _, tt := range []struct {
		name string
		call string
		want []string
	}{
		{name: "Codex", call: `{"command":"go test ./...","cwd":"/src","reason":"check\nresults","extra":"keep me"}`, want: []string{"Command:  go test ./...\n", "Run in:   /src\n", `Reason:   check\x0aresults`, `"extra": "keep me"`}},
		{name: "Claude", call: `{"tool_name":"Bash","tool_input":{"command":"ls\u001b[2K","cwd":"/src\nTitle: spoofed"},"tool_use_id":"id42"}`, want: []string{`Command:  ls\x1b[2K`, `Run in:   /src\x0aTitle: spoofed`, `"tool_use_id": "id42"`}},
		{name: "Bash input", call: `{"toolName":"Bash","input":{"command":"pwd"}}`, want: []string{"Command:  pwd\n"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, WriteRequest(&out, permission(tt.call, "Allow?")))
			for _, want := range tt.want {
				require.Contains(t, out.String(), want)
			}
			require.NotContains(t, out.String(), "\x1b")
			require.NotContains(t, out.String(), "\nTitle: spoofed")
			require.Less(t, strings.Index(out.String(), "Command:"), strings.Index(out.String(), "Full tool call:"))
		})
	}
}

func TestWriteRequestDecisionScope(t *testing.T) {
	request := permission("", "Allow?")
	request.AnswerSpec.Options = append(request.AnswerSpec.Options,
		models.ActionitemanswerOption{ID: "reject_always", Label: "No, and stop the turn", Kind: optional("reject_once")},
		models.ActionitemanswerOption{ID: "allow_always", Label: "Custom choice", Kind: optional("choice")},
	)
	var out bytes.Buffer
	require.NoError(t, WriteRequest(&out, request))
	for _, want := range []string{
		"[Allow once] Label of a", "[Allow now and for future matches] Label of b",
		"[Deny once] Label of c", "[Deny now and for future matches] Label of d",
		"[Deny once] No, and stop the turn", "allow_always   Custom choice",
	} {
		require.Contains(t, out.String(), want)
	}
}
