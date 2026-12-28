package agentlink

import (
	"encoding/json"
	"fmt"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// Error codes the host puts in command.ack. The contract leaves the code
// free text; these are the codes this host sends.
const (
	AckExpired      = "expired"
	AckUnauthorized = "unauthorized"
	AckUnsupported  = agentwire.ErrorCodeUnsupported
	AckNotFound     = "not_found"
	AckFailed       = "failed"
	AckTakenOver    = agentwire.ErrorCodeTakenOver
	AckRootRefused  = "root_not_allowed"
	// AckLoginExpired refuses a session start because the Nullify login on
	// this host has expired. The user must run `nullify auth login` on it.
	AckLoginExpired = "login_expired"
	// AckResourceSaturated refuses a session start because the host lacks
	// sufficient disk, memory, or session headroom.
	AckResourceSaturated = "resource_saturated"
)

// Option ids of a permission request: each is the kind of its option.
const (
	OptionAllowOnce    = agentwire.OptionAllowOnce
	OptionAllowAlways  = agentwire.OptionAllowAlways
	OptionRejectOnce   = agentwire.OptionRejectOnce
	OptionRejectAlways = agentwire.OptionRejectAlways
)

// PermissionOption is the option of a permission request that kind names.
func PermissionOption(kind, label string) agentwire.RequestOption {
	return agentwire.RequestOption{ID: kind, Label: label, Kind: kind}
}

// CDPJPEGQuality is the first JPEG quality of a cdp or port screencast.
const CDPJPEGQuality = 60

// RunKindAgentHost is the broadcast run kind of a host topic.
const RunKindAgentHost = "agent_host"

// HostTopic is the broadcast topic of a host: agent_host#<hostKey>.
func HostTopic(hostKey string) string { return RunKindAgentHost + "#" + hostKey }

// AnswerValue is the answer to a request: one option, several options or
// free text. It is the JSON of agentwire.Answer.Answer and of
// agentwire.RequestCancel.Answer.
type AnswerValue struct {
	OptionID  string   `json:"optionId,omitempty"`
	OptionIDs []string `json:"optionIds,omitempty"`
	Text      string   `json:"text,omitempty"`
}

// ParseAnswer decodes the answer of an agentwire.Answer.
func ParseAnswer(raw json.RawMessage) (AnswerValue, error) {
	var v AnswerValue
	if err := json.Unmarshal(raw, &v); err != nil {
		return AnswerValue{}, fmt.Errorf("%w: answer: %v", agentwire.ErrInvalidMessage, err)
	}
	return v, nil
}

// RawAnswer encodes v for the wire.
func (v AnswerValue) RawAnswer() json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

// subscribe is the broadcast subscribe action of a host.
type subscribe struct {
	Action  string `json:"action"`
	RunKind string `json:"runKind"`
	RunID   string `json:"runId"`
	SinceID string `json:"sinceId,omitempty"`
}

// pushFrame is a row of the host topic as the broadcast pusher sends it.
// Data holds the body of a server-to-host message, or a whole agent
// envelope.
type pushFrame struct {
	V      int             `json:"v"`
	Type   string          `json:"type"`
	Topic  string          `json:"topic"`
	ID     string          `json:"id"`
	Cursor string          `json:"cursor,omitempty"`
	Data   json.RawMessage `json:"data"`
}

// decodeBody decodes and validates the body of env as T.
func decodeBody[T any, P interface {
	*T
	agentwire.Body
}](env agentwire.Envelope) (T, error) {
	var v T
	if err := json.Unmarshal(env.Body, P(&v)); err != nil {
		return v, fmt.Errorf("%w: %s body: %v", agentwire.ErrInvalidMessage, env.Type, err)
	}
	if err := P(&v).Validate(); err != nil {
		return v, err
	}
	return v, nil
}

// encodeFrame encodes a stream frame and refuses one that breaks the
// protocol or MaxFrameBytes.
func encodeFrame(f agentwire.StreamFrame) ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(raw) > agentwire.MaxFrameBytes {
		return nil, fmt.Errorf("%w: stream frame of %d bytes", agentwire.ErrTooLarge, len(raw))
	}
	return raw, nil
}
