package voice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/topagent"
)

// Options supplies the user's voice tools and UI callbacks.
// Meeting disables all tools and typed input regardless of caller configuration.
type Options struct {
	Meeting    bool
	Tools      *topagent.ToolRegistry
	Confirm    func(ctx context.Context, name, input string) bool
	Text       <-chan string
	Transcript func(speaker, text string)
	Status     func(string)
}

func (o Options) status(s string) {
	if o.Status != nil {
		o.Status(s)
	}
}

func (o Options) caption(role, text string) {
	if o.Transcript != nil && text != "" {
		o.Transcript(role, text)
	}
}

func connect(ctx context.Context, token gateway.GatewayToken) (*websocket.Conn, error) {
	u, err := url.Parse(token.GatewayURL)
	if err != nil || u.Hostname() == "" || u.User != nil || token.Token == "" {
		return nil, errors.New("missing or invalid voice gateway credentials")
	}
	loopbackHTTP := u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
	if u.Scheme != "https" && !loopbackHTTP {
		return nil, errors.New("voice gateway requires HTTPS")
	}
	u.RawQuery, u.Fragment = "", ""
	u = u.JoinPath("bedrock", "voice")
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	socket, resp, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token.Token}, "X-Nullify-Usage-Source": {"cli_topagent"}},
	})
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("voice unavailable (HTTP %d)", resp.StatusCode)
		}
		return nil, errors.New("could not connect to the voice gateway")
	}
	socket.SetReadLimit(256 << 10)
	var first frame
	if err := wsjson.Read(ctx, socket, &first); err != nil || first.Ready == "" {
		_ = socket.CloseNow()
		return nil, errors.New("voice gateway did not become ready")
	}
	return socket, nil
}

// Run streams one conversation. It stops capture and playback before returning.
func Run(ctx context.Context, token gateway.GatewayToken, audio Audio, opts Options) error {
	socket, err := connect(ctx, token)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	defer func() { _ = socket.CloseNow() }()
	s := stream{socket: socket, prompt: ulid.Make().String(), mic: ulid.Make().String()}
	if opts.Meeting {
		opts.Tools, opts.Confirm, opts.Text = nil, nil, nil
	}
	if err := s.start(ctx, opts); err != nil {
		return fmt.Errorf("start voice: %w", err)
	}
	defer s.finish(ctx)

	ctx, cancel := context.WithCancel(ctx)
	defer audio.Interrupt()
	defer cancel()
	incoming := make(chan frame)
	mic := make(chan []byte)
	stopped := make(chan error, 2)

	workers.Go(func() {
		for {
			var f frame
			if err := wsjson.Read(context.WithoutCancel(ctx), socket, &f); err != nil {
				if websocket.CloseStatus(err) == 4002 {
					stopped <- errors.New("voice budget reached")
				} else {
					stopped <- errors.New("voice connection ended")
				}
				return
			}
			select {
			case incoming <- f:
			case <-ctx.Done():
				return
			}
		}
	})
	workers.Go(func() {
		stopped <- audio.Capture(ctx, func(pcm []byte) error {
			select {
			case mic <- append([]byte(nil), pcm...):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	})

	opts.status("Mic live")
	idle := time.NewTimer(time.Minute)
	defer idle.Stop()
	if opts.Meeting {
		idle.Stop()
	}
	var expiry <-chan time.Time
	var current turn
	var pending *toolCall
	seen := map[string]bool{}
	results := make(chan toolResult)
	turnCtx, stopTurn := context.WithCancel(ctx)
	defer func() { stopTurn() }()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-stopped:
			return err
		case <-idle.C:
			return errors.New("voice stopped after one minute of inactivity")
		case <-expiry:
			return ErrSessionExpired
		case pcm := <-mic:
			if err := s.block(ctx, s.mic, "audioInput", fields{"content": pcm}); err != nil {
				return err
			}
		case text, ok := <-opts.Text:
			if !ok {
				opts.Text = nil
				continue
			}
			if err := s.text(ctx, "USER", text, ""); err != nil {
				return err
			}
			opts.caption("You", text)
			idle.Reset(time.Minute)
		case res := <-results:
			if res.turn != turnCtx {
				continue
			}
			opts.status("Mic live")
			if err := s.text(ctx, "TOOL", res.content, res.id); err != nil {
				return err
			}
		case f := <-incoming:
			if f.Warning == "session_expiring" && expiry == nil {
				opts.status("Mic live · ending in 30s")
				expiry = time.After(29 * time.Second)
			}
			e := f.Event
			if !opts.Meeting && (e.TextOutput != nil || e.AudioOutput != nil) {
				idle.Reset(time.Minute)
			}
			interrupted, err := current.receive(ctx, f, audio, opts)
			if err != nil {
				return err
			}
			if interrupted {
				audio.Interrupt()
				pending = nil
				stopTurn()
				nextTurn, cancelTurn := context.WithCancel(ctx)
				turnCtx, stopTurn = nextTurn, cancelTurn
				opts.status("Mic live")
				continue
			}
			if e.ToolUse != nil {
				pending = e.ToolUse
			}
			if e.ContentEnd == nil || e.ContentEnd.Type != "TOOL" || pending == nil {
				continue
			}
			call := *pending
			pending = nil
			if opts.Meeting || e.ContentEnd.StopReason != "TOOL_USE" || seen[call.ToolUseID] || call.ToolUseID == "" {
				continue
			}
			if call.ToolName == "end_conversation" {
				return nil
			}
			if len(seen) >= 32 {
				return errors.New("voice tool limit reached")
			}
			seen[call.ToolUseID] = true
			opts.status("Mic live · checking")
			parent := turnCtx
			workers.Go(func() {
				result := toolResult{turn: parent, id: call.ToolUseID, content: opts.execute(parent, call)}
				select {
				case results <- result:
				case <-parent.Done():
				}
			})
		}
	}
}

type toolResult struct {
	turn        context.Context
	id, content string
}

func permitted(name string, writes bool) bool {
	switch name {
	case "list_agent_sessions", "get_agent_session", "list_machines", "list_action_items", "list_local_sessions":
		return true
	case "start_agent_session", "control_agent_session", "send_agent_message", "control_local_session", "start_local_session":
		return writes
	}
	return false
}

func (o Options) execute(ctx context.Context, call toolCall) string {
	const failure = "Result unavailable. Do not claim success or retry."
	if o.Meeting || o.Tools == nil || !permitted(call.ToolName, o.Confirm != nil) || len(call.Content) > 4096 || !json.Valid([]byte(call.Content)) {
		return failure
	}
	if call.ToolName == "start_local_session" {
		var input struct{ Approvals bool }
		if err := json.Unmarshal([]byte(call.Content), &input); err != nil || !input.Approvals {
			return "Starting local sessions by voice requires approvals set to true."
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if !permitted(call.ToolName, false) && !o.Confirm(ctx, call.ToolName, call.Content) {
		return "Change declined. Do not retry."
	}
	if ctx.Err() != nil {
		return failure
	}
	out, err := o.Tools.Execute(ctx, call.ToolName, json.RawMessage(call.Content))
	if err != nil {
		return failure
	}
	return out
}

type turn struct {
	muted   bool
	speaker string
	text    strings.Builder
}

func (t *turn) receive(ctx context.Context, f frame, audio Audio, o Options) (bool, error) {
	e := f.Event
	if start := e.ContentStart; start != nil {
		t.text.Reset()
		t.speaker = ""
		if start.Role == "ASSISTANT" && start.Type == "AUDIO" {
			t.muted = false
		}
		var fields struct{ GenerationStage string }
		if start.Type == "TEXT" && json.Unmarshal([]byte(start.AdditionalModelFields), &fields) == nil && fields.GenerationStage == "FINAL" {
			switch start.Role {
			case "USER":
				t.speaker = "You"
			case "ASSISTANT":
				t.speaker = "Assistant"
			}
		}
	}
	if e.AudioOutput != nil && !t.muted {
		if err := audio.Play(ctx, e.AudioOutput.Content); err != nil {
			return false, err
		}
	}
	var marker struct{ Interrupted bool }
	if e.TextOutput != nil {
		_ = json.Unmarshal([]byte(e.TextOutput.Content), &marker)
		if t.speaker != "" && t.text.Len() < 65536 {
			t.text.WriteString(e.TextOutput.Content)
		}
	}
	if marker.Interrupted || e.ContentEnd != nil && e.ContentEnd.StopReason == "INTERRUPTED" {
		t.muted = true
		t.speaker = ""
		return true, nil
	}
	if e.ContentEnd != nil && e.ContentEnd.Type == "TEXT" && t.speaker != "" {
		o.caption(t.speaker, t.text.String())
		t.speaker = ""
	}
	return false, nil
}
