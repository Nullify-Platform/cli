package agentlink

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
)

var (
	// ErrNoBrowser means the host has no Chromium for cdp and port streams.
	ErrNoBrowser = errors.New("no Chromium or Chrome on this host for a browser stream")
	errBadPort   = errors.New("a port preview needs a port from 1 to 65535")
	errCDPClosed = errors.New("the browser closed the DevTools pipe")
)

// CDPLauncher opens a browser screencast of url.
type CDPLauncher interface {
	Open(ctx context.Context, url string, interactive bool, emit func([]byte)) (StreamSource, error)
}

const (
	screencastWidth   = 1280
	screencastHeight  = 800
	minJPEGQuality    = 20
	minScreencastSide = 320
	cdpCallTimeout    = 15 * time.Second
	frameInterval     = time.Second / agentwire.MaxCDPFramesPerSec
)

// ChromeLauncher starts a headless Chromium with --remote-debugging-pipe for
// each stream.
type ChromeLauncher struct {
	Path string
}

// FindChrome returns a launcher for the first browser it finds, or nil.
// NULLIFY_CHROME names one explicitly.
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
	return nil
}

// Open starts the browser on url and streams JPEG frames to emit.
func (l *ChromeLauncher) Open(ctx context.Context, url string, interactive bool, emit func([]byte)) (StreamSource, error) {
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
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
	}
	sc, err := startScreencast(ctx, chromeOut, chromeIn, url, interactive, emit, time.Now)
	if err != nil {
		cleanup()
		return nil, err
	}
	sc.cleanup = cleanup
	return sc, nil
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
// within the stream caps: at most 5 frames a second and 48 KB a frame.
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

func startScreencast(ctx context.Context, r io.Reader, w io.Writer, url string, interactive bool, emit func([]byte), now func() time.Time) (*screencast, error) {
	sc := &screencast{w: w, emit: emit, now: now, interactive: interactive, pending: map[int]chan cdpMessage{},
		quality: agentwire.CDPJPEGQuality, width: screencastWidth, closed: make(chan struct{}), frames: make(chan cdpMessage, 4)}
	go sc.read(r)
	go sc.frameLoop()

	var target struct {
		TargetID string `json:"targetId"`
	}
	if err := sc.call(ctx, "", "Target.createTarget", map[string]any{"url": url}, &target); err != nil {
		return nil, err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := sc.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached); err != nil {
		return nil, err
	}
	sc.mu.Lock()
	sc.session = attached.SessionID
	sc.mu.Unlock()
	if err := sc.call(ctx, attached.SessionID, "Page.enable", nil, nil); err != nil {
		return nil, err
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
// over 48 KB lowers the JPEG quality, then the size, and restarts the cast.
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

// Input sends one DevTools Input.* command from an authorized viewer.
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
	if !strings.HasPrefix(in.Method, "Input.") {
		return fmt.Errorf("browser input %q is not an Input command", in.Method)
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
