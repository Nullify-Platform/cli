package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"
)

const (
	rpcMaxLine       = 8 << 20
	rpcCallTimeout   = 60 * time.Second
	rpcMethodMissing = -32601
)

// errAgentClosed means that an agent closed its connection to the daemon.
var errAgentClosed = errors.New("the agent closed its connection")

// peerMessage is a JSON-RPC 2.0 call, notification or reply, one on each line.
type peerMessage struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *peerError      `json:"error,omitempty"`
}

type peerError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *peerError) Error() string { return "error " + strconv.Itoa(e.Code) + ": " + e.Message }

// rpcPeer speaks JSON-RPC with an agent on its stdin and stdout.
type rpcPeer struct {
	// version is the "jsonrpc" member of each message, or "" to leave it out.
	version string
	// handle gets the calls and notifications of the agent in order.
	handle func(peerMessage)

	writeMu sync.Mutex
	w       io.Writer

	mu      sync.Mutex
	nextID  int64
	pending map[string]chan peerMessage
	// closed is closed when the agent has no more output.
	closed chan struct{}
}

func newRPCPeer(version string, w io.Writer, handle func(peerMessage)) *rpcPeer {
	return &rpcPeer{version: version, w: w, handle: handle, pending: map[string]chan peerMessage{}, closed: make(chan struct{})}
}

func (p *rpcPeer) write(m peerMessage) error {
	m.JSONRPC = p.version
	line, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode the message to the agent: %w", err)
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write to the agent: %w", err)
	}
	return nil
}

func (p *rpcPeer) notify(method string, params any) error {
	m := peerMessage{Method: method}
	if params != nil {
		m.Params = mustJSON(params)
	}
	return p.write(m)
}

// reply answers a call of the agent.
func (p *rpcPeer) reply(id json.RawMessage, result any) error {
	return p.write(peerMessage{ID: id, Result: mustJSON(result)})
}

// refuse answers a call of the agent that the daemon cannot serve.
func (p *rpcPeer) refuse(id json.RawMessage, reason string) error {
	return p.write(peerMessage{ID: id, Error: &peerError{Code: rpcMethodMissing, Message: reason}})
}

// call calls the agent and returns the result. A timeout of 0 waits until the
// agent replies or closes.
func (p *rpcPeer) call(ctx context.Context, method string, params any, timeout time.Duration) (json.RawMessage, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", method, err)
	}
	p.mu.Lock()
	p.nextID++
	id := strconv.FormatInt(p.nextID, 10)
	reply := make(chan peerMessage, 1)
	p.pending[id] = reply
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.pending, id)
		p.mu.Unlock()
	}()

	if err := p.write(peerMessage{ID: json.RawMessage(id), Method: method, Params: raw}); err != nil {
		return nil, err
	}
	var expired <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		expired = timer.C
	}
	select {
	case m := <-reply:
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %w", method, m.Error)
		}
		return m.Result, nil
	case <-p.closed:
		return nil, fmt.Errorf("%s: %w", method, errAgentClosed)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-expired:
		return nil, fmt.Errorf("%s: no reply from the agent in %s", method, timeout)
	}
}

// read serves the output of the agent until it ends.
func (p *rpcPeer) read(stdout io.Reader) {
	defer close(p.closed)
	br := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 && len(line) <= rpcMaxLine {
			var m peerMessage
			if json.Unmarshal(line, &m) == nil {
				p.receive(m)
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *rpcPeer) receive(m peerMessage) {
	if m.Method != "" {
		p.handle(m)
		return
	}
	p.mu.Lock()
	reply := p.pending[string(m.ID)]
	delete(p.pending, string(m.ID))
	p.mu.Unlock()
	if reply != nil {
		reply <- m
	}
}
