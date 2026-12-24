package agentlink

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/nullify-platform/cli/internal/agentwire"
)

var (
	// ErrNoBrowser means the host has no Chromium for port streams.
	ErrNoBrowser = errors.New("no Chromium or Chrome on this host for a browser stream")
	// ErrNoSessionBrowser means the session runs no browser that a cdp
	// stream can attach to.
	ErrNoSessionBrowser = errors.New("the session runs no browser with a DevTools port")
	errBadPort          = errors.New("a port preview needs a port from 1 to 65535")
	errCDPClosed        = errors.New("the browser closed the DevTools pipe")
)

// CDPLauncher opens the browser streams of a session.
type CDPLauncher interface {
	// CanOpenPort reports whether this machine has a browser for OpenPort.
	CanOpenPort() bool
	// OpenPort starts a view-only browser on http://127.0.0.1:<port>.
	OpenPort(ctx context.Context, port int, emit func([]byte)) (StreamSource, error)
	// Attach screencasts a page of the browser whose DevTools endpoint
	// listens on one of ports. target picks a page by its target id; any
	// other value picks the first page.
	Attach(ctx context.Context, ports []int, target string, interactive bool, emit func([]byte)) (StreamSource, error)
}

const (
	screencastWidth   = 1280
	screencastHeight  = 800
	minJPEGQuality    = 20
	minScreencastSide = 320
	cdpCallTimeout    = 15 * time.Second
	frameInterval     = time.Second / agentwire.MaxCDPFramesPerSec
	devToolsProbe     = 2 * time.Second
	devToolsReadLimit = 32 << 20
)

// ChromeLauncher starts a headless Chromium with --remote-debugging-pipe for
// each port stream, and attaches cdp streams to the session's own browser.
// With no Path it attaches but has no port streams.
type ChromeLauncher struct {
	Path string
}

// FindChrome returns a launcher with the first browser it finds.
// NULLIFY_CHROME names one explicitly. A launcher with no browser still
// attaches to the browser of a session.
func FindChrome() *ChromeLauncher {
	candidates := []string{os.Getenv("NULLIFY_CHROME"), "chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return &ChromeLauncher{Path: p}
		}
	}
	return &ChromeLauncher{}
}

// CanOpenPort reports whether the launcher has a browser.
func (l *ChromeLauncher) CanOpenPort() bool { return l.Path != "" }

// OpenPort starts the browser on a loopback port and streams JPEG frames to
// emit. The browser and every process it starts end with the stream.
func (l *ChromeLauncher) OpenPort(ctx context.Context, port int, emit func([]byte)) (StreamSource, error) {
	if l.Path == "" {
		return nil, ErrNoBrowser
	}
	if port < 1 || port > 65535 {
		return nil, errBadPort
	}
	url := "http://127.0.0.1:" + strconv.Itoa(port)
	dir, err := os.MkdirTemp("", "nullify-cdp-*")
	if err != nil {
		return nil, fmt.Errorf("create browser profile: %w", err)
	}
	toChrome, chromeIn, err := os.Pipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	chromeOut, fromChrome, err := os.Pipe()
	if err != nil {
		_ = toChrome.Close()
		_ = chromeIn.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	cmd := exec.CommandContext(ctx, l.Path, "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
		"--user-data-dir="+dir, fmt.Sprintf("--window-size=%d,%d", screencastWidth, screencastHeight), "about:blank")
	cmd.ExtraFiles = []*os.File{toChrome, fromChrome}
	containBrowser(cmd)
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{toChrome, chromeIn, chromeOut, fromChrome} {
			_ = f.Close()
		}
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("start browser: %w", err)
	}
	_ = toChrome.Close()
	_ = fromChrome.Close()

	cleanup := func() {
		_ = chromeIn.Close()
		_ = chromeOut.Close()
		killBrowser(cmd)
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
	}
	sc, err := startScreencast(ctx, chromeOut, chromeIn, createTarget(url), false, emit, time.Now)
	if err != nil {
		cleanup()
		return nil, err
	}
	sc.cleanup = cleanup
	return sc, nil
}

// Attach finds the DevTools endpoint among ports and screencasts one of its
// pages. It never opens a page or a URL, and it leaves the browser running
// when the stream ends.
func (l *ChromeLauncher) Attach(ctx context.Context, ports []int, target string, interactive bool, emit func([]byte)) (StreamSource, error) {
	for _, port := range ports {
		path, ok := devToolsPath(ctx, port)
		if !ok {
			continue
		}
		ws, _, err := websocket.Dial(ctx, "ws://127.0.0.1:"+strconv.Itoa(port)+path, &websocket.DialOptions{HTTPClient: noRedirects})
		if err != nil {
			return nil, fmt.Errorf("connect to the session browser: %w", err)
		}
		ws.SetReadLimit(devToolsReadLimit)
		wctx, cancel := context.WithCancel(context.Background())
		pipe := newWSPipe(wctx, ws)
		sc, err := startScreencast(ctx, pipe, pipe, existingPage(target), interactive, emit, time.Now)
		if err != nil {
			cancel()
			_ = ws.CloseNow()
			return nil, err
		}
		sc.cleanup = func() {
			detachCtx, stop := context.WithTimeout(context.Background(), time.Second)
			sc.mu.Lock()
			session := sc.session
			sc.mu.Unlock()
			_ = sc.call(detachCtx, session, "Page.stopScreencast", nil, nil)
			_ = sc.call(detachCtx, "", "Target.detachFromTarget", map[string]any{"sessionId": session}, nil)
			stop()
			cancel()
			_ = ws.Close(websocket.StatusNormalClosure, "")
		}
		return sc, nil
	}
	return nil, ErrNoSessionBrowser
}

// noRedirects is the HTTP client of the DevTools probe and dial. It does not
// follow a redirect, so a session port cannot send them to another host.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// devToolsPath asks a loopback port for its DevTools browser endpoint and
// returns the path of its WebSocket. The host part of the reply is not
// used, so the stream stays on the loopback port.
func devToolsPath(ctx context.Context, port int) (string, bool) {
	pctx, cancel := context.WithTimeout(ctx, devToolsProbe)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/json/version", nil)
	if err != nil {
		return "", false
	}
	resp, err := noRedirects.Do(req)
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
	u, err := neturl.Parse(v.WebSocketDebuggerURL)
	if err != nil || u.Scheme != "ws" || !strings.HasPrefix(u.Path, "/devtools/browser/") {
		return "", false
	}
	return u.Path, true
}

// pickTarget returns the target id that a screencast attaches to.
type pickTarget func(ctx context.Context, sc *screencast) (string, error)

func createTarget(url string) pickTarget {
	return func(ctx context.Context, sc *screencast) (string, error) {
		var target struct {
			TargetID string `json:"targetId"`
		}
		err := sc.call(ctx, "", "Target.createTarget", map[string]any{"url": url}, &target)
		return target.TargetID, err
	}
}

func existingPage(want string) pickTarget {
	return func(ctx context.Context, sc *screencast) (string, error) {
		var targets struct {
			TargetInfos []struct {
				TargetID string `json:"targetId"`
				Type     string `json:"type"`
			} `json:"targetInfos"`
		}
		if err := sc.call(ctx, "", "Target.getTargets", nil, &targets); err != nil {
			return "", err
		}
		first := ""
		for _, t := range targets.TargetInfos {
			if t.Type != "page" {
				continue
			}
			if t.TargetID == want {
				return t.TargetID, nil
			}
			if first == "" {
				first = t.TargetID
			}
		}
		if first == "" {
			return "", ErrNoSessionBrowser
		}
		return first, nil
	}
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

type cdpMessage struct {
	ID        int             `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// screencast drives one page over the DevTools protocol and keeps its frames
// within the stream caps: at most agentwire.MaxCDPFramesPerSec frames a second
// and agentwire.MaxCDPFrameBytes a frame.
type screencast struct {
	w           io.Writer
	emit        func([]byte)
	now         func() time.Time
	interactive bool
	cleanup     func()

	writeMu sync.Mutex
	mu      sync.Mutex
	nextID  int
	pending map[int]chan cdpMessage
	session string
	last    time.Time
	quality int
	width   int
	closed  chan struct{}
	frames  chan cdpMessage
	once    sync.Once
}

func startScreencast(ctx context.Context, r io.Reader, w io.Writer, pick pickTarget, interactive bool, emit func([]byte), now func() time.Time) (*screencast, error) {
	sc := &screencast{w: w, emit: emit, now: now, interactive: interactive, pending: map[int]chan cdpMessage{},
		quality: CDPJPEGQuality, width: screencastWidth, closed: make(chan struct{}), frames: make(chan cdpMessage, 4)}
	go sc.read(r)
	go sc.frameLoop()

	targetID, err := pick(ctx, sc)
	if err != nil {
		return nil, err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := sc.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": targetID, "flatten": true}, &attached); err != nil {
		return nil, err
	}
	sc.mu.Lock()
	sc.session = attached.SessionID
	sc.mu.Unlock()
	if err := sc.call(ctx, attached.SessionID, "Page.enable", nil, nil); err != nil {
		return nil, err
	}
	if interactive {
		if err := sc.call(ctx, attached.SessionID, "Page.setInterceptFileChooserDialog", map[string]any{"enabled": true}, nil); err != nil {
			return nil, err
		}
	}
	if err := sc.start(ctx); err != nil {
		return nil, err
	}
	return sc, nil
}

func (sc *screencast) start(ctx context.Context) error {
	sc.mu.Lock()
	params := map[string]any{"format": "jpeg", "quality": sc.quality, "maxWidth": sc.width, "maxHeight": sc.width * screencastHeight / screencastWidth}
	session := sc.session
	sc.mu.Unlock()
	return sc.call(ctx, session, "Page.startScreencast", params, nil)
}

func (sc *screencast) write(m cdpMessage) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if _, err := sc.w.Write(append(raw, 0)); err != nil {
		return fmt.Errorf("write DevTools pipe: %w", err)
	}
	return nil
}

func (sc *screencast) call(ctx context.Context, session, method string, params any, out any) error {
	var raw json.RawMessage
	if params != nil {
		var err error
		if raw, err = json.Marshal(params); err != nil {
			return err
		}
	}
	sc.mu.Lock()
	sc.nextID++
	id := sc.nextID
	reply := make(chan cdpMessage, 1)
	sc.pending[id] = reply
	sc.mu.Unlock()
	defer func() {
		sc.mu.Lock()
		delete(sc.pending, id)
		sc.mu.Unlock()
	}()

	if err := sc.write(cdpMessage{ID: id, Method: method, Params: raw, SessionID: session}); err != nil {
		return err
	}
	timer := time.NewTimer(cdpCallTimeout)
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
	case <-sc.closed:
		return errCDPClosed
	case <-timer.C:
		return fmt.Errorf("%s: no reply in %s", method, cdpCallTimeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (sc *screencast) read(r io.Reader) {
	defer sc.once.Do(func() { close(sc.closed) })
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		raw, err := br.ReadBytes(0)
		if err != nil {
			return
		}
		var m cdpMessage
		if json.Unmarshal(raw[:len(raw)-1], &m) != nil {
			continue
		}
		if m.ID != 0 {
			sc.mu.Lock()
			reply := sc.pending[m.ID]
			sc.mu.Unlock()
			if reply != nil {
				reply <- m
			}
			continue
		}
		if m.Method == "Page.screencastFrame" {
			select {
			case sc.frames <- m:
			default:
				sc.ack(m)
			}
		}
	}
}

func (sc *screencast) frameLoop() {
	for {
		select {
		case <-sc.closed:
			return
		case m := <-sc.frames:
			sc.frame(m)
		}
	}
}

func (sc *screencast) ack(m cdpMessage) {
	var p struct {
		SessionID int `json:"sessionId"`
	}
	if json.Unmarshal(m.Params, &p) == nil {
		_ = sc.write(cdpMessage{Method: "Page.screencastFrameAck", Params: mustRaw(map[string]int{"sessionId": p.SessionID}), SessionID: m.SessionID})
	}
}

// frame acknowledges a frame and passes it on when it fits the caps. A frame
// over agentwire.MaxCDPFrameBytes lowers the JPEG quality, then the size, and restarts the cast.
func (sc *screencast) frame(m cdpMessage) {
	sc.ack(m)
	var p struct {
		Data string `json:"data"`
	}
	if json.Unmarshal(m.Params, &p) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cdpCallTimeout)
	defer cancel()

	jpeg, err := base64.StdEncoding.DecodeString(p.Data)
	if err != nil {
		return
	}
	now := sc.now()
	sc.mu.Lock()
	tooSoon := !sc.last.IsZero() && now.Sub(sc.last) < frameInterval
	tooBig := len(jpeg) > agentwire.MaxCDPFrameBytes
	if tooBig {
		switch {
		case sc.quality-10 >= minJPEGQuality:
			sc.quality -= 10
		case sc.width*3/4 >= minScreencastSide:
			sc.width = sc.width * 3 / 4
		}
	}
	if !tooSoon && !tooBig {
		sc.last = now
	}
	session := sc.session
	sc.mu.Unlock()

	switch {
	case tooBig:
		_ = sc.call(ctx, session, "Page.stopScreencast", nil, nil)
		_ = sc.start(ctx)
	case !tooSoon:
		sc.emit(jpeg)
	}
}

// browserInputs are the DevTools commands that a viewer may send: mouse,
// keys, text and touch. Drag events can carry local files, so they are not
// among them.
var browserInputs = []string{"Input.dispatchMouseEvent", "Input.dispatchKeyEvent", "Input.insertText", "Input.dispatchTouchEvent"}

// errBrowserInputRefused means a viewer sent a DevTools command that is not
// mouse, key, text or touch input.
var errBrowserInputRefused = errors.New("this browser input is not allowed")

// Input sends one mouse, key, text or touch command from an authorized
// viewer.
func (sc *screencast) Input(_ agentwire.Actor, p []byte) error {
	if !sc.interactive {
		return errors.New("this browser stream is view only")
	}
	var in struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(p, &in); err != nil {
		return fmt.Errorf("decode browser input: %w", err)
	}
	if !slices.Contains(browserInputs, in.Method) {
		return fmt.Errorf("%w: %q", errBrowserInputRefused, in.Method)
	}
	sc.mu.Lock()
	session := sc.session
	sc.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), cdpCallTimeout)
	defer cancel()
	var params any
	if len(in.Params) > 0 {
		params = in.Params
	}
	return sc.call(ctx, session, in.Method, params, nil)
}

// Resize sets the page viewport in CSS pixels.
func (sc *screencast) Resize(width, height int) error {
	sc.mu.Lock()
	session := sc.session
	sc.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), cdpCallTimeout)
	defer cancel()
	return sc.call(ctx, session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false}, nil)
}

// Close stops the browser.
func (sc *screencast) Close() {
	if sc.cleanup != nil {
		sc.cleanup()
	}
}

func mustRaw(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return raw
}
