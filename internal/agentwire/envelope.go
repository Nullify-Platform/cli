// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Envelope wraps every agent message:
// {"action":"agent","v":1,"type":"<type>","id":"<ULID>","sessionId":"...","body":{...}}.
// ID is a ULID the sender makes; a reply names it in Error.RefID.
type Envelope struct {
	Action    string          `json:"action"`
	V         int             `json:"v"`
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	SessionID string          `json:"sessionId,omitempty"`
	Body      json.RawMessage `json:"body"`
}

// NewEnvelope validates body and wraps it in an envelope with id and
// sessionID.
func NewEnvelope(id, sessionID string, body Body) (Envelope, error) {
	if err := body.Validate(); err != nil {
		return Envelope{}, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Envelope{}, fmt.Errorf("agentwire: encode %s body: %w", body.MessageType(), err)
	}
	env := Envelope{Action: ActionAgent, V: Version, Type: body.MessageType(), ID: id, SessionID: sessionID, Body: raw}
	if err := env.validateHeader(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// Encode returns the envelope as JSON and refuses one over MaxMessageBytes.
func (e Envelope) Encode() ([]byte, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("agentwire: encode envelope: %w", err)
	}
	if len(raw) > MaxMessageBytes {
		return nil, fmt.Errorf("%w: %d bytes is over %d", ErrTooLarge, len(raw), MaxMessageBytes)
	}
	return raw, nil
}

// DecodeEnvelope parses and validates one agent message, and returns the
// envelope and its typed body. Unknown fields are ignored, so a newer peer can
// add fields.
func DecodeEnvelope(raw []byte) (Envelope, Body, error) {
	if len(raw) > MaxMessageBytes {
		return Envelope{}, nil, fmt.Errorf("%w: %d bytes is over %d", ErrTooLarge, len(raw), MaxMessageBytes)
	}

	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Envelope{}, nil, invalid("envelope is not JSON: %v", err)
	}
	if err := env.validateHeader(); err != nil {
		return Envelope{}, nil, err
	}

	body := newBody[env.Type]()
	if err := json.Unmarshal(env.Body, body); err != nil {
		return Envelope{}, nil, invalid("%s body: %v", env.Type, err)
	}
	if err := body.Validate(); err != nil {
		return Envelope{}, nil, err
	}
	return env, body, nil
}

func (e Envelope) validateHeader() error {
	if e.Action != ActionAgent {
		return invalid("action %q is not %q", e.Action, ActionAgent)
	}
	if e.V != Version {
		return fmt.Errorf("%w: version %d is not %d", ErrUnsupportedVersion, e.V, Version)
	}
	if _, ok := newBody[e.Type]; !ok {
		return fmt.Errorf("%w: %q", ErrUnknownType, e.Type)
	}
	if !IsULID(e.ID) {
		return invalid("id %q is not a ULID", e.ID)
	}
	if slices.Contains(sessionScoped, e.Type) && e.SessionID == "" {
		return invalid("a %s message needs a sessionId", e.Type)
	}
	if len(e.Body) == 0 {
		return invalid("body is required")
	}
	return nil
}
