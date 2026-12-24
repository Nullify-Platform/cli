package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

// Environment of a claude-code session, its hook calls and its channel relay.
const (
	ClaudeSocketEnv  = "NULLIFY_AGENT_SOCK"
	ClaudeSessionEnv = "NULLIFY_AGENT_SID"
)

// claudeConfigDirEnv names the configuration folder of claude-code.
const claudeConfigDirEnv = "CLAUDE_CONFIG_DIR"

// Messages on the hook socket. A hook call sends hook.event and gets ok. The
// channel relay sends channel.hello, then channel.ready and
// channel.permission_request; the daemon sends channel.verdict,
// channel.forget and channel.message.
const (
	typeHookEvent       = "hook.event"
	typeChannelHello    = "channel.hello"
	typeChannelReady    = "channel.ready"
	typeChannelPermReq  = "channel.permission_request"
	typeChannelVerdict  = "channel.verdict"
	typeChannelForget   = "channel.forget"
	typeChannelMessage  = "channel.message"
	hookSendTimeout     = 500 * time.Millisecond
	maxHookPayload      = 512 << 10
	maxHookPromptBytes  = 16 << 10
	channelBackoffStart = 50 * time.Millisecond
	channelBackoffMax   = 2 * time.Second
	defaultMCPProtocol  = "2025-06-18"
	rpcMethodNotFound   = -32601
)

const channelInstructions = `Messages in <channel source="` + claudeChannelName + `"> tags come from the session owner ` +
	`or an operator of this machine, sent from Nullify. Act on each one as on a message that the user types in this terminal.`

type claudeHookBody struct {
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
}

type claudeChannelHello struct {
	Ready bool               `json:"ready"`
	Open  []claudePermission `json:"open,omitempty"`
}

type claudePermReqBody struct {
	Request claudePermission `json:"request"`
}

type claudeVerdictBody struct {
	RequestID string `json:"request_id"`
	Behavior  string `json:"behavior"`
}

type claudeForgetBody struct {
	RequestID string `json:"request_id"`
}

type claudeMessageBody struct {
	Content string `json:"content"`
}

// RunClaudeHook runs one Claude hook call for `nullify agent hook <event>`.
// It sends the payload on stdin to the daemon hook socket and waits a short
// time for the reply. It writes nothing to stdout, so Claude continues as if
// no hook ran, and it always returns exit status 0.
func RunClaudeHook(ctx context.Context, event string, stdin io.Reader, getenv func(string) string) int {
	payload, err := io.ReadAll(io.LimitReader(stdin, 64<<20))
	if err != nil || !json.Valid(payload) {
		return 0
	}
	sock, sid := getenv(ClaudeSocketEnv), getenv(ClaudeSessionEnv)
	if sock == "" || sid == "" {
		return 0
	}
	_ = sendClaudeHook(ctx, sock, sid, event, trimHookPayload(payload))
	return 0
}

func sendClaudeHook(ctx context.Context, sock, sid, event string, payload []byte) error {
	ctx, cancel := context.WithTimeout(ctx, hookSendTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	env, err := NewRequest("h1", typeHookEvent, sid, claudeHookBody{Event: event, Payload: payload})
	if err != nil {
		return err
	}
	if err := NewWriter(conn).Write(env); err != nil {
		return err
	}
	_, err = NewReader(conn, MaxLine).Next()
	return err
}

// trimHookPayload drops the large fields of a hook payload so that one hook
// call fits in one wire line.
func trimHookPayload(payload []byte) []byte {
	if len(payload) <= maxHookPayload {
		return payload
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return payload
	}
	delete(m, "tool_response")
	delete(m, "last_assistant_message")
	if raw, ok := m["prompt"]; ok && len(raw) > maxHookPromptBytes {
		var prompt string
		if json.Unmarshal(raw, &prompt) == nil {
			m["prompt"] = mustJSON(cutUTF8(prompt, maxHookPromptBytes))
		}
	}
	if out, err := json.Marshal(m); err == nil && len(out) <= maxHookPayload {
		return out
	}
	delete(m, "tool_input")
	out, err := json.Marshal(m)
	if err != nil {
		return payload
	}
	return out
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// RunClaudeChannel runs the channel relay for `nullify agent channel`.
// Claude starts it as a stdio MCP server. The relay connects to the daemon
// hook socket, sends Claude's permission requests to the daemon and gives
// Claude the daemon's verdicts and messages. It keeps each open request until
// the daemon forgets it and sends it again after a reconnect. It returns when
// stdin closes or ctx ends.
func RunClaudeChannel(ctx context.Context, sock, sid string, stdin io.Reader, stdout io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	r := &channelRelay{sock: sock, sid: sid, out: stdout, events: make(chan any), open: map[string]claudePermission{}}

	lines := make(chan []byte)
	go readRelayLines(ctx, stdin, lines)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.link(ctx)
	}()
	defer wg.Wait()
	defer cancel()

	for {
		select {
		case <-ctx.Done():
			return nil
		case line, ok := <-lines:
			if !ok {
				return nil
			}
			r.mcp(line)
		case ev := <-r.events:
			r.hostEvent(ev)
		}
	}
}

type relayUp struct {
	w    *Writer
	sent claudeChannelHello
}

type relayDownEv struct{ w *Writer }

type relayEnv struct {
	w   *Writer
	env Envelope
}

type relaySnapshot struct{ reply chan claudeChannelHello }

type channelRelay struct {
	sock   string
	sid    string
	out    io.Writer
	events chan any

	ready bool
	open  map[string]claudePermission
	order []string
	host  *Writer
}

func readRelayLines(ctx context.Context, r io.Reader, lines chan<- []byte) {
	defer close(lines)
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *channelRelay) write(m rpcMessage) {
	m.JSONRPC = "2.0"
	line, err := json.Marshal(m)
	if err != nil {
		return
	}
	_, _ = r.out.Write(append(line, '\n'))
}

func (r *channelRelay) toHost(typ string, body any) {
	if r.host == nil {
		return
	}
	env, err := NewRequest("", typ, r.sid, body)
	if err != nil {
		return
	}
	_ = r.host.Write(env)
}

func (r *channelRelay) mcp(line []byte) {
	var m rpcMessage
	if json.Unmarshal(line, &m) != nil || m.Method == "" {
		return
	}

	if len(m.ID) > 0 {
		switch m.Method {
		case "initialize":
			var params struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(m.Params, &params)
			if params.ProtocolVersion == "" {
				params.ProtocolVersion = defaultMCPProtocol
			}
			r.write(rpcMessage{ID: m.ID, Result: map[string]any{
				"protocolVersion": params.ProtocolVersion,
				"capabilities": map[string]any{"experimental": map[string]any{
					"claude/channel":            map[string]any{},
					"claude/channel/permission": map[string]any{},
				}},
				"serverInfo":   map[string]string{"name": claudeChannelName, "version": "1"},
				"instructions": channelInstructions,
			}})
		case "ping":
			r.write(rpcMessage{ID: m.ID, Result: map[string]any{}})
		default:
			r.write(rpcMessage{ID: m.ID, Error: &rpcError{Code: rpcMethodNotFound, Message: "method not found: " + m.Method}})
		}
		return
	}

	switch m.Method {
	case "notifications/initialized":
		r.ready = true
		r.toHost(typeChannelReady, struct{}{})
	case "notifications/claude/channel/permission_request":
		var p claudePermission
		if json.Unmarshal(m.Params, &p) != nil || p.RequestID == "" {
			return
		}
		if _, ok := r.open[p.RequestID]; !ok {
			r.order = append(r.order, p.RequestID)
		}
		r.open[p.RequestID] = p
		r.toHost(typeChannelPermReq, claudePermReqBody{Request: p})
	}
}

func (r *channelRelay) snapshot() claudeChannelHello {
	hello := claudeChannelHello{Ready: r.ready}
	for _, id := range r.order {
		hello.Open = append(hello.Open, r.open[id])
	}
	return hello
}

func (r *channelRelay) hostEvent(ev any) {
	switch ev := ev.(type) {
	case relaySnapshot:
		ev.reply <- r.snapshot()
	case relayUp:
		r.host = ev.w
		for _, id := range r.order {
			if !slices.ContainsFunc(ev.sent.Open, func(p claudePermission) bool { return p.RequestID == id }) {
				r.toHost(typeChannelPermReq, claudePermReqBody{Request: r.open[id]})
			}
		}
		if r.ready && !ev.sent.Ready {
			r.toHost(typeChannelReady, struct{}{})
		}
	case relayDownEv:
		if r.host == ev.w {
			r.host = nil
		}
	case relayEnv:
		r.fromHost(ev.env)
	}
}

func (r *channelRelay) fromHost(env Envelope) {
	switch env.Type {
	case typeChannelVerdict:
		var body claudeVerdictBody
		if env.DecodePayload(&body) == nil {
			r.write(rpcMessage{Method: "notifications/claude/channel/permission", Params: mustJSON(body)})
		}
	case typeChannelForget:
		var body claudeForgetBody
		if env.DecodePayload(&body) == nil {
			delete(r.open, body.RequestID)
			r.order = slices.DeleteFunc(r.order, func(id string) bool { return id == body.RequestID })
		}
	case typeChannelMessage:
		var body claudeMessageBody
		if env.DecodePayload(&body) == nil && r.ready {
			r.write(rpcMessage{Method: "notifications/claude/channel", Params: mustJSON(map[string]any{"content": body.Content})})
		}
	}
}

func (r *channelRelay) link(ctx context.Context) {
	backoff := channelBackoffStart
	for ctx.Err() == nil {
		if r.connect(ctx) {
			backoff = channelBackoffStart
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, channelBackoffMax)
	}
}

func (r *channelRelay) connect(ctx context.Context) bool {
	dialCtx, cancel := context.WithTimeout(ctx, time.Second)
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", r.sock)
	cancel()
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	reply := make(chan claudeChannelHello, 1)
	if !r.post(ctx, relaySnapshot{reply: reply}) {
		return false
	}
	var hello claudeChannelHello
	select {
	case hello = <-reply:
	case <-ctx.Done():
		return false
	}

	w := NewWriter(conn)
	env, err := NewRequest("r_hello", typeChannelHello, r.sid, hello)
	if err != nil || w.Write(env) != nil {
		return false
	}
	reader := NewReader(conn, MaxLine)
	ok, err := reader.Next()
	if err != nil || ok.Type != TypeOK {
		return false
	}
	if !r.post(ctx, relayUp{w: w, sent: hello}) {
		return false
	}
	for {
		msg, err := reader.Next()
		if err != nil {
			r.post(ctx, relayDownEv{w: w})
			return true
		}
		if !r.post(ctx, relayEnv{w: w, env: msg}) {
			return true
		}
	}
}

func (r *channelRelay) post(ctx context.Context, ev any) bool {
	select {
	case r.events <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}
