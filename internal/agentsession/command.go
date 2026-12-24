package agentsession

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
)

// ErrCommandRefused reports a command that the host of the session refused.
var ErrCommandRefused = errors.New("the session did not accept the command")

// clockSlack is more than the clocks of two servers differ.
const clockSlack = time.Minute

// Command is an instruction that Nullify accepted for a session.
type Command struct {
	ID      string
	kind    string
	session *Session
	cursor  string
}

var ackDetails = map[string]string{
	"expired":       "it reached the host too late",
	"run_ended":     "the session ended first",
	"unauthorized":  "the host does not let you control this session",
	"unsupported":   "this agent does not support it, or the Nullify CLI on the host is too old",
	"not_found":     "the host does not know this session",
	"taken_over":    "another person has control of the session",
	"login_expired": "the Nullify login on the host has expired",
}

// Send gives the session a command: a message, pause, resume, cancel, takeover
// or release. text is the message, and reason says why for the others.
func (s *Session) Send(ctx context.Context, kind, text, reason string) (*Command, error) {
	session, err := s.Get(ctx)
	if err != nil {
		return nil, err
	}
	updated, err := time.Parse(time.RFC3339Nano, session.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("read the time of the session: %w", err)
	}

	in := api.CreateManagerAgentSessionsSessionIdCommandsInput{SessionID: s.id, ControlID: ulid.Make().String(), Kind: kind}
	if text != "" {
		in.Text = &text
	}
	if reason != "" {
		in.Reason = &reason
	}
	if _, err := s.api.CreateManagerAgentSessionsSessionIdCommands(ctx, in); err != nil {
		return nil, err
	}
	return &Command{ID: in.ControlID, kind: kind, session: s, cursor: cursorAt(updated.Add(-clockSlack))}, nil
}

// Wait waits until the host acts on the command and reports whether it did.
// It is false when the host said nothing in time: the command stays queued for
// up to agentwire.CommandExpiry. A refusal is ErrCommandRefused. A failure of
// the network or the server is not a refusal, so Wait reads again.
func (c *Command) Wait(ctx context.Context) (bool, error) {
	deadline := time.Now().Add(c.session.timing.ackWait)
	for {
		done, err := c.acknowledged(ctx)
		if done || err != nil && !Transient(err) {
			return done, err
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		if err := sleep(ctx, c.session.timing.ackPoll); err != nil {
			return false, err
		}
	}
}

func (c *Command) acknowledged(ctx context.Context) (bool, error) {
	for {
		page, err := c.session.eventsAfter(ctx, c.cursor)
		if err != nil {
			return false, err
		}
		for _, event := range page.Events {
			if event.Type != eventAck {
				continue
			}
			var ack struct {
				ControlID string `json:"controlId"`
				Status    string `json:"status"`
				Detail    string `json:"detail"`
			}
			if json.Unmarshal(event.Data, &ack) == nil && ack.ControlID == c.ID {
				return ackResult(ack.Status, ack.Detail)
			}
		}
		if len(page.Events) > 0 {
			c.cursor = page.Events[len(page.Events)-1].ID
		}
		if deref(page.NextCursor) == "" || len(page.Events) == 0 {
			break
		}
	}

	if c.kind != agentwire.CommandCancel {
		return false, nil
	}
	session, err := c.session.Get(ctx)
	if err != nil {
		return false, err
	}
	return agentwire.IsTerminalStatus(string(session.Status)), nil
}

func ackResult(status, detail string) (bool, error) {
	if status != "error" && status != "dropped" {
		return true, nil
	}
	why, ok := ackDetails[detail]
	if !ok {
		why = chat.SafeLine(detail)
	}
	if why == "" {
		return false, ErrCommandRefused
	}
	return false, fmt.Errorf("%w: %s", ErrCommandRefused, why)
}
