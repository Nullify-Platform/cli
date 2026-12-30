// Package cdp is a small client of the Chrome DevTools protocol, over the
// pipe of a browser that this process started or a loopback DevTools port.
package cdp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

var (
	// ErrClosed means that the browser closed the DevTools connection.
	ErrClosed = errors.New("the browser closed the DevTools pipe")
	// ErrNoDevTools means that no browser answers on the port.
	ErrNoDevTools = errors.New("no browser with a DevTools endpoint on this port")
)

const (
	callTimeout  = 15 * time.Second
	probeTimeout = 2 * time.Second
	readLimit    = 32 << 20
)

// Message is one message of the protocol.
type Message struct {
	ID        int             `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Conn is a connection to one browser. Messages are separated by a NUL, as
// on --remote-debugging-pipe.
type Conn struct {
	w       io.Writer
	onEvent func(Message)
	closed  chan struct{}
	stop    func()

	writeMu sync.Mutex
	mu      sync.Mutex
	nextID  int
	pending map[int]chan Message
}

// NewConn serves the protocol over r and w. onEvent gets each event on the
// read loop, so it must not call Call.
func NewConn(r io.Reader, w io.Writer, onEvent func(Message)) *Conn {
	c := &Conn{w: w, onEvent: onEvent, closed: make(chan struct{}), stop: func() {}, pending: map[int]chan Message{}}
	go c.read(r)
	return c
}

// Dial connects to the browser on a loopback DevTools port.
func Dial(ctx context.Context, port int, onEvent func(Message)) (*Conn, error) {
	path, ok := endpoint(ctx, port)
	if !ok {
		return nil, fmt.Errorf("%w: %d", ErrNoDevTools, port)
	}
	ws, _, err := websocket.Dial(ctx, "ws://127.0.0.1:"+strconv.Itoa(port)+path, &websocket.DialOptions{HTTPClient: loopbackClient})
	if err != nil {
		return nil, fmt.Errorf("connect to the browser: %w", err)
	}
	ws.SetReadLimit(readLimit)
	wctx, cancel := context.WithCancel(context.Background())
	pipe := newWSPipe(wctx, ws)
	c := NewConn(pipe, pipe, onEvent)
	c.stop = func() {
		cancel()
		_ = ws.CloseNow()
	}
	return c, nil
}

// Close ends a connection that Dial opened. The browser keeps running.
func (c *Conn) Close() { c.stop() }

// Closed is closed when the browser ended the connection.
func (c *Conn) Closed() <-chan struct{} { return c.closed }

// loopbackClient probes and dials a port. It uses no proxy and follows no
// redirect, so the port cannot send it to another host.
var loopbackClient = &http.Client{
	Transport:     &http.Transport{Proxy: nil},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// endpoint asks a loopback port for its DevTools browser endpoint and
// returns the path of its WebSocket. The host part of the reply is not used,
// so the connection stays on the loopback port.
func endpoint(ctx context.Context, port int) (string, bool) {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/json/version", nil)
	if err != nil {
		return "", false
	}
	resp, err := loopbackClient.Do(req)
	if err != nil {
		return "", false
	}
	defer func() { _ = resp.Body.Close() }()
	var v struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v) != nil {
		return "", false
	}
	u, err := url.Parse(v.WebSocketDebuggerURL)
	if err != nil || u.Scheme != "ws" || !strings.HasPrefix(u.Path, "/devtools/browser/") {
		return "", false
	}
	return u.Path, true
}

// wsPipe carries DevTools messages over a WebSocket as the NUL-delimited
// stream of --remote-debugging-pipe.
type wsPipe struct {
	ctx context.Context
	ws  *websocket.Conn
	r   *io.PipeReader
}

func newWSPipe(ctx context.Context, ws *websocket.Conn) *wsPipe {
	r, w := io.Pipe()
	go func() {
		for {
			_, msg, err := ws.Read(ctx)
			if err != nil {
				_ = w.CloseWithError(err)
				return
			}
			if _, err := w.Write(append(msg, 0)); err != nil {
				return
			}
		}
	}()
	return &wsPipe{ctx: ctx, ws: ws, r: r}
}

func (p *wsPipe) Read(b []byte) (int, error) { return p.r.Read(b) }

func (p *wsPipe) Write(b []byte) (int, error) {
	if err := p.ws.Write(p.ctx, websocket.MessageText, bytes.TrimSuffix(b, []byte{0})); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Send writes a message and waits for no reply.
func (c *Conn) Send(m Message) error {
	if m.ID == 0 && m.Method != "" {
		c.mu.Lock()
		c.nextID++
		m.ID = c.nextID
		c.mu.Unlock()
	}

	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.w.Write(append(raw, 0)); err != nil {
		return fmt.Errorf("write DevTools pipe: %w", err)
	}
	return nil
}

// Call runs a command in the target session, or on the browser when session
// is empty, and decodes its result into out.
func (c *Conn) Call(ctx context.Context, session, method string, params, out any) error {
	var raw json.RawMessage
	if params != nil {
		var err error
		if raw, err = json.Marshal(params); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	reply := make(chan Message, 1)
	c.pending[id] = reply
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	if err := c.Send(Message{ID: id, Method: method, Params: raw, SessionID: session}); err != nil {
		return err
	}
	timer := time.NewTimer(callTimeout)
	defer timer.Stop()
	select {
	case m := <-reply:
		if m.Error != nil {
			return fmt.Errorf("%s: %s", method, m.Error.Message)
		}
		if out != nil && len(m.Result) > 0 {
			return json.Unmarshal(m.Result, out)
		}
		return nil
	case <-c.closed:
		return ErrClosed
	case <-timer.C:
		return fmt.Errorf("%s: no reply in %s", method, callTimeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Conn) read(r io.Reader) {
	defer close(c.closed)
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		raw, err := br.ReadBytes(0)
		if err != nil {
			return
		}
		var m Message
		if json.Unmarshal(raw[:len(raw)-1], &m) != nil {
			continue
		}
		if m.ID == 0 {
			if c.onEvent != nil {
				c.onEvent(m)
			}
			continue
		}
		c.mu.Lock()
		reply := c.pending[m.ID]
		delete(c.pending, m.ID)
		c.mu.Unlock()
		if reply != nil {
			reply <- m
		}
	}
}

// Page is a tab of the browser.
type Page struct {
	ID    string `json:"targetId"`
	Type  string `json:"type"`
	URL   string `json:"url"`
	Title string `json:"title"`
	// OpenerID is the tab whose page opened this one.
	OpenerID string `json:"openerId,omitempty"`
}

// Pages returns the tabs of the browser.
func (c *Conn) Pages(ctx context.Context) ([]Page, error) {
	var targets struct {
		TargetInfos []Page `json:"targetInfos"`
	}
	if err := c.Call(ctx, "", "Target.getTargets", nil, &targets); err != nil {
		return nil, err
	}
	var pages []Page
	for _, t := range targets.TargetInfos {
		if t.Type == "page" {
			pages = append(pages, t)
		}
	}
	return pages, nil
}

// Attach returns the session of a tab.
func (c *Conn) Attach(ctx context.Context, page string) (string, error) {
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	err := c.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": page, "flatten": true}, &attached)
	return attached.SessionID, err
}
