package agentlink

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/cdp"
)

var (
	// ErrNoBrowser means the host has no Chromium for port streams.
	ErrNoBrowser = errors.New("no Chromium or Chrome on this host for a browser stream")
	// ErrNoSessionBrowser means the session runs no browser that a cdp
	// stream can attach to.
	ErrNoSessionBrowser = errors.New("the session runs no browser with a DevTools port")
	errBadPort          = errors.New("a port preview needs a port from 1 to 65535")
)

// CDPLauncher opens the browser streams of a session.
type CDPLauncher interface {
	// CanOpenPort reports whether this machine has a browser for OpenPort.
	CanOpenPort() bool
	// OpenPort starts a view-only browser on http://127.0.0.1:<port>. ended
	// is called when the browser is gone.
	OpenPort(ctx context.Context, port int, emit func([]byte), ended func()) (StreamSource, error)
	// Attach screencasts a page of the browser whose DevTools endpoint
	// listens on one of ports. page returns the target id of the page to
	// show, and any other value is the first page. The cast follows it when
	// it changes. ended is called when the browser is gone.
	Attach(ctx context.Context, ports []int, page func() string, interactive bool, emit func([]byte), ended func()) (StreamSource, error)
}

const (
	screencastWidth   = 1280
	screencastHeight  = 800
	minJPEGQuality    = 20
	minScreencastSide = 320
	cdpCallTimeout    = 15 * time.Second
	frameInterval     = time.Second / agentwire.MaxCDPFramesPerSec
	followInterval    = 500 * time.Millisecond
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
func (l *ChromeLauncher) OpenPort(ctx context.Context, port int, emit func([]byte), ended func()) (StreamSource, error) {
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
	sc := newScreencast(false, emit, time.Now)
	sc.conn = cdp.NewConn(chromeOut, chromeIn, sc.event)
	sc.cleanup = cleanup
	var target struct {
		TargetID string `json:"targetId"`
	}
	if err := sc.conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": url}, &target); err != nil {
		cleanup()
		return nil, err
	}
	if err := sc.show(ctx, target.TargetID); err != nil {
		cleanup()
		return nil, err
	}
	go sc.frameLoop(ended)
	go sc.inputLoop()
	return sc, nil
}

// Attach finds the DevTools endpoint among ports and screencasts one of its
// pages. It never opens a page or a URL, and it leaves the browser running
// when the stream ends.
func (l *ChromeLauncher) Attach(ctx context.Context, ports []int, page func() string, interactive bool, emit func([]byte), ended func()) (StreamSource, error) {
	for _, port := range ports {
		sc := newScreencast(interactive, emit, time.Now)
		conn, err := cdp.Dial(ctx, port, sc.event)
		if errors.Is(err, cdp.ErrNoDevTools) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sc.conn = conn
		want := page()
		if err := sc.showWanted(ctx, want); err != nil {
			conn.Close()
			return nil, err
		}
		fctx, stop := context.WithCancel(context.Background())
		sc.cleanup = func() {
			stop()
			go sc.detach()
		}
		go sc.frameLoop(ended)
		go sc.inputLoop()
		go sc.follow(fctx, page, want)
		return sc, nil
	}
	return nil, ErrNoSessionBrowser
}

// screencast drives one page over the DevTools protocol and keeps its frames
// within the stream caps: at most agentwire.MaxCDPFramesPerSec frames a second
// and agentwire.MaxCDPFrameBytes a frame.
type screencast struct {
	conn        *cdp.Conn
	emit        func([]byte)
	now         func() time.Time
	interactive bool
	cleanup     func()
	frames      chan cdp.Message
	// inputs holds the viewer input until the page takes it: a page that
	// hangs takes none, and must not hold up the agent link.
	inputs chan browserInput
	// failed holds the last input that the page refused.
	failed chan error

	mu      sync.Mutex
	session string
	last    time.Time
	quality int
	width   int
}

func newScreencast(interactive bool, emit func([]byte), now func() time.Time) *screencast {
	return &screencast{emit: emit, now: now, interactive: interactive, quality: CDPJPEGQuality, width: screencastWidth, frames: make(chan cdp.Message, 4),
		inputs: make(chan browserInput, 64), failed: make(chan error, 1)}
}

func (sc *screencast) current() string {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.session
}

// show casts the page and stops the cast before it.
func (sc *screencast) show(ctx context.Context, page string) error {
	session, err := sc.conn.Attach(ctx, page)
	if err != nil {
		return err
	}
	if err := sc.conn.Call(ctx, session, "Page.enable", nil, nil); err != nil {
		return err
	}
	if sc.interactive {
		if err := sc.conn.Call(ctx, session, "Page.setInterceptFileChooserDialog", map[string]any{"enabled": true}, nil); err != nil {
			return err
		}
	}
	sc.hide(ctx)
	sc.mu.Lock()
	sc.session = session
	sc.mu.Unlock()
	return sc.start(ctx)
}

// hide stops the cast of the current page, which can be gone.
func (sc *screencast) hide(ctx context.Context) {
	if session := sc.current(); session != "" {
		_ = sc.conn.Call(ctx, session, "Page.stopScreencast", nil, nil)
		_ = sc.conn.Call(ctx, "", "Target.detachFromTarget", map[string]any{"sessionId": session}, nil)
	}
}

// detach lets go of a browser that keeps running. A page that hangs answers
// late or never, so the caller must not wait for it.
func (sc *screencast) detach() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sc.hide(ctx)
	sc.conn.Close()
}

// showWanted casts the page want, or the first page when there is none.
func (sc *screencast) showWanted(ctx context.Context, want string) error {
	pages, err := sc.conn.Pages(ctx)
	if err != nil {
		return err
	}
	if len(pages) == 0 {
		return ErrNoSessionBrowser
	}
	chosen := pages[0].ID
	if slices.ContainsFunc(pages, func(p cdp.Page) bool { return p.ID == want }) {
		chosen = want
	}
	return sc.show(ctx, chosen)
}

// follow casts another page when the one to show changes.
func (sc *screencast) follow(ctx context.Context, page func() string, shown string) {
	t := time.NewTicker(followInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sc.conn.Closed():
			return
		case <-t.C:
			if want := page(); want != shown && sc.showWanted(ctx, want) == nil {
				shown = want
			}
		}
	}
}

func (sc *screencast) start(ctx context.Context) error {
	sc.mu.Lock()
	params := map[string]any{"format": "jpeg", "quality": sc.quality, "maxWidth": sc.width, "maxHeight": sc.width * screencastHeight / screencastWidth}
	session := sc.session
	sc.mu.Unlock()
	return sc.conn.Call(ctx, session, "Page.startScreencast", params, nil)
}

// event takes a frame off the read loop, and drops one that the cast has no
// time for.
func (sc *screencast) event(m cdp.Message) {
	if m.Method != "Page.screencastFrame" {
		return
	}
	select {
	case sc.frames <- m:
	default:
		go sc.ack(m)
	}
}

func (sc *screencast) frameLoop(ended func()) {
	for {
		select {
		case <-sc.conn.Closed():
			ended()
			return
		case m := <-sc.frames:
			sc.frame(m)
		}
	}
}

func (sc *screencast) ack(m cdp.Message) {
	var p struct {
		SessionID int `json:"sessionId"`
	}
	if json.Unmarshal(m.Params, &p) == nil {
		_ = sc.conn.Send(cdp.Message{Method: "Page.screencastFrameAck", Params: mustRaw(map[string]int{"sessionId": p.SessionID}), SessionID: m.SessionID})
	}
}

// frame acknowledges a frame and passes it on when it fits the caps. A frame
// over agentwire.MaxCDPFrameBytes lowers the JPEG quality, then the size, and restarts the cast.
func (sc *screencast) frame(m cdp.Message) {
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
		_ = sc.conn.Call(ctx, session, "Page.stopScreencast", nil, nil)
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

// errBrowserBusy means that the page takes no input now.
var errBrowserBusy = errors.New("the page does not take input")

// browserInput is one DevTools command that waits for the page.
type browserInput struct {
	method string
	params any
}

// queue passes input on without waiting for the page. It returns the error of
// an earlier input that failed.
func (sc *screencast) queue(in browserInput) error {
	select {
	case sc.inputs <- in:
	default:
		return errBrowserBusy
	}
	select {
	case err := <-sc.failed:
		return fmt.Errorf("earlier browser input: %w", err)
	default:
		return nil
	}
}

func (sc *screencast) inputLoop() {
	for {
		select {
		case <-sc.conn.Closed():
			return
		case in := <-sc.inputs:
			ctx, cancel := context.WithTimeout(context.Background(), cdpCallTimeout)
			err := sc.conn.Call(ctx, sc.current(), in.method, in.params, nil)
			cancel()
			if err == nil {
				continue
			}
			select {
			case sc.failed <- err:
			default:
			}
		}
	}
}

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
	var params any
	if len(in.Params) > 0 {
		params = in.Params
	}
	return sc.queue(browserInput{method: in.Method, params: params})
}

// Resize sets the page viewport in CSS pixels.
func (sc *screencast) Resize(width, height int) error {
	return sc.queue(browserInput{method: "Emulation.setDeviceMetricsOverride", params: map[string]any{"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false}})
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
