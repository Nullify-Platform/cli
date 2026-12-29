package agentsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/termsafe"
)

// maxQuestionBytes is the size at which Nullify cuts the text of a request
// and does not say so.
const maxQuestionBytes = 8000

// kindChoice is the kind of an option that neither allows nor rejects a tool
// call.
const kindChoice = "choice"

var (
	// ErrNoRequest reports a session with no open request, or none with the
	// id that was asked for.
	ErrNoRequest = errors.New("the session has no such open request")

	// ErrChooseRequest reports a session with several open requests when none
	// was named.
	ErrChooseRequest = errors.New("the session has more than one open request; name one")

	// ErrDecision reports a decision that the request does not take.
	ErrDecision = errors.New("this request does not take that answer")

	// ErrPartialRequest refuses an approval of a request that may not show all
	// of what it asks for.
	ErrPartialRequest = errors.New("the text of this request may be cut, so the CLI does not approve it: read it on the machine that runs the session, or deny it")

	// ErrRequestChanged refuses an answer to a request that is not the one the
	// person read.
	ErrRequestChanged = errors.New("the request changed after it was shown; read it again")
)

// Decision is the answer of a person. Exactly one of Approve, Deny, Options
// and Text is set.
type Decision struct {
	Approve bool
	Deny    bool
	Options []string
	Text    string
	Reason  string
}

// PickRequest returns the open request id, or the only open request when id is
// empty.
func PickRequest(open []models.EndpointsActionItem, id string) (models.EndpointsActionItem, error) {
	if id == "" && len(open) > 1 {
		return models.EndpointsActionItem{}, ErrChooseRequest
	}
	for _, request := range open {
		if id == "" || request.ID == id {
			return request, nil
		}
	}
	return models.EndpointsActionItem{}, ErrNoRequest
}

// ToolName returns the exact name of the tool that a request wants to use, or
// "" when the agent did not name it.
func ToolName(request models.EndpointsActionItem) string {
	var call map[string]json.RawMessage
	if json.Unmarshal([]byte(deref(request.ToolCall)), &call) != nil {
		return ""
	}
	for _, key := range []string{"tool_name", "toolName"} {
		var name string
		if json.Unmarshal(call[key], &name) == nil && name != "" {
			return name
		}
	}
	return ""
}

type commandContext struct {
	Command string `json:"command"`
	Cwd     string `json:"cwd"`
	Reason  string `json:"reason"`
}

func requestCommand(call, name string) commandContext {
	var fields struct {
		commandContext
		ToolInput *commandContext `json:"tool_input"`
		Input     *commandContext `json:"input"`
	}
	if json.Unmarshal([]byte(call), &fields) != nil {
		return commandContext{}
	}
	switch name {
	case "":
		return fields.commandContext
	case "Bash":
		if fields.ToolInput != nil {
			return *fields.ToolInput
		}
		if fields.Input != nil {
			return *fields.Input
		}
	}
	return commandContext{}
}

func decisionScope(option models.ActionitemanswerOption) string {
	switch deref(option.Kind) {
	case agentlink.OptionAllowOnce:
		return "[Allow once] "
	case agentlink.OptionAllowAlways:
		return "[Allow now and for future matches] "
	case agentlink.OptionRejectOnce:
		return "[Deny once] "
	case agentlink.OptionRejectAlways:
		return "[Deny now and for future matches] "
	default:
		return ""
	}
}

// WriteRequest writes all of a request: the tool name, the tool call and the
// question, never shortened. A character that a terminal does not show as
// itself is written as an escape, so nothing in the request can hide.
func WriteRequest(w io.Writer, request models.EndpointsActionItem) error {
	var b strings.Builder
	field := func(label, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%-9s %s\n", label+":", oneLine(value))
		}
	}
	field("Request", request.ID)
	field("Title", request.Title)
	field("Expires", deref(request.ExpiresAt))

	if call := deref(request.ToolCall); call != "" {
		name := ToolName(request)
		command := requestCommand(call, name)
		if name == "" {
			name = "(the agent gave no tool name; read the full call)"
		}
		field("Tool", name)
		if command.Command != "" {
			field("Command", command.Command)
			field("Run in", command.Cwd)
			field("Reason", command.Reason)
		}
		b.WriteString("Full tool call:\n")
		b.WriteString(indented(visibleCall(call)))
	}
	b.WriteString("Question:\n")
	b.WriteString(indented(termsafe.Visible(request.DetailedQuestion)))
	if cutQuestion(request) {
		b.WriteString("The text can be incomplete: Nullify cuts it at this length.\n")
	}

	if options := requestOptions(request); len(options) > 0 {
		b.WriteString("Answers:\n")
		for _, option := range options {
			fmt.Fprintf(&b, "  %-14s %s%s\n", oneLine(option.ID), decisionScope(option), oneLine(option.Label))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Answer returns the answer of decision to request. It refuses an answer that
// the request does not offer, and an approval of a request that can be
// incomplete.
func Answer(request models.EndpointsActionItem, decision Decision) (models.ActionitemanswerAnswer, error) {
	var answer models.ActionitemanswerAnswer
	if decision.Reason != "" {
		answer.Reason = &decision.Reason
	}

	if request.AnswerType == agentwire.AnswerFreeText {
		if decision.Text == "" {
			return answer, fmt.Errorf("%w: it asks for text", ErrDecision)
		}
		answer.Text = &decision.Text
		return answer, nil
	}
	if decision.Text != "" {
		if request.AnswerSpec == nil || !deref(request.AnswerSpec.AllowOther) {
			return answer, fmt.Errorf("%w: choose one of %s", ErrDecision, optionIDs(request))
		}
		answer.Other = &decision.Text
		return answer, nil
	}

	chosen, err := chooseOptions(request, decision)
	if err != nil {
		return answer, err
	}
	if cutQuestion(request) && !allReject(request, chosen) {
		return answer, ErrPartialRequest
	}
	if request.AnswerType == agentwire.AnswerMultiChoice {
		for _, option := range chosen {
			answer.OptionIds = append(answer.OptionIds, option.ID)
		}
		return answer, nil
	}
	if len(chosen) != 1 {
		return answer, fmt.Errorf("%w: choose exactly one of %s", ErrDecision, optionIDs(request))
	}
	answer.OptionID = &chosen[0].ID
	return answer, nil
}

// Digest identifies what a request asks for and the answers that it takes.
func Digest(request models.EndpointsActionItem) string {
	raw, _ := json.Marshal([]any{request.Title, request.DetailedQuestion, request.ToolCall, request.AnswerType, request.AnswerSpec})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Respond sends the answer of decision to the open request id. digest is the
// Digest of the request that the person read: Respond reads the request again
// and refuses to answer another one.
func (s *Session) Respond(ctx context.Context, id, digest string, decision Decision) error {
	session, err := s.Get(ctx)
	if err != nil {
		return err
	}
	request, err := PickRequest(session.OpenRequests, id)
	if err != nil {
		return err
	}
	if Digest(request) != digest {
		return ErrRequestChanged
	}
	answer, err := Answer(request, decision)
	if err != nil {
		return err
	}
	_, err = s.api.CreateManagerActionItemsActionItemIdAnswer(ctx, api.CreateManagerActionItemsActionItemIdAnswerInput{ActionItemID: request.ID, Answer: answer})
	return err
}

func chooseOptions(request models.EndpointsActionItem, decision Decision) ([]models.ActionitemanswerOption, error) {
	matches := []models.ActionitemanswerOption{}
	for _, option := range requestOptions(request) {
		kind := deref(option.Kind)
		if slices.Contains(decision.Options, option.ID) || decision.Approve && kind == agentlink.OptionAllowOnce || decision.Deny && kind == agentlink.OptionRejectOnce {
			matches = append(matches, option)
		}
	}
	if len(matches) == 0 || len(matches) < len(decision.Options) {
		return nil, fmt.Errorf("%w: choose one of %s", ErrDecision, optionIDs(request))
	}
	return matches, nil
}

// allReject reports whether every chosen option surely refuses the request.
func allReject(request models.EndpointsActionItem, chosen []models.ActionitemanswerOption) bool {
	for _, option := range chosen {
		kind := deref(option.Kind)
		plainNo := request.AnswerType == agentwire.AnswerYesNo && (kind == "" || kind == kindChoice) && option.ID == "no"
		if kind != agentlink.OptionRejectOnce && kind != agentlink.OptionRejectAlways && !plainNo {
			return false
		}
	}
	return true
}

// requestOptions returns the options of a request. A yes or no question can
// name none.
func requestOptions(request models.EndpointsActionItem) []models.ActionitemanswerOption {
	if request.AnswerSpec != nil && len(request.AnswerSpec.Options) > 0 {
		return request.AnswerSpec.Options
	}
	return map[string][]models.ActionitemanswerOption{
		agentwire.AnswerYesNo: {{ID: "yes", Label: "Yes"}, {ID: "no", Label: "No"}},
	}[request.AnswerType]
}

func optionIDs(request models.EndpointsActionItem) string {
	ids := []string{}
	for _, option := range requestOptions(request) {
		ids = append(ids, oneLine(option.ID))
	}
	return strings.Join(ids, ", ")
}

func cutQuestion(request models.EndpointsActionItem) bool {
	return deref(request.ToolCall) == "" && len(request.DetailedQuestion) >= maxQuestionBytes-utf8Max
}

// utf8Max is the most bytes that a cut on a character boundary takes off.
const utf8Max = 4

func visibleCall(call string) string {
	var pretty bytes.Buffer
	if json.Indent(&pretty, []byte(call), "", "  ") != nil {
		return termsafe.Visible(call)
	}
	return termsafe.Visible(string(termsafe.JSON(pretty.Bytes())))
}

func oneLine(s string) string {
	return strings.ReplaceAll(termsafe.Visible(s), "\n", `\x0a`)
}

func indented(text string) string {
	return "  " + strings.ReplaceAll(strings.TrimRight(text, "\n"), "\n", "\n  ") + "\n"
}
