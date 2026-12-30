package agentlink

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentbrowser"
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
	// Profile names a persistent Chrome profile under
	// ~/.nullify/agent/chrome-profiles/<name>. Empty uses an ephemeral temp dir.
	Profile string
	// ProfileBaseDir overrides the parent directory of persistent profiles (for tests).
	ProfileBaseDir string
}

var validChromeProfileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ErrInvalidChromeProfile means a Chrome profile name is not safe for a directory name.
var ErrInvalidChromeProfile = errors.New("invalid chrome profile name")

// ChromeProfileDir resolves and creates a persistent Chrome profile directory
// under baseDir (default ~/.nullify/agent/chrome-profiles) with 0700 permissions.
func ChromeProfileDir(name, baseDir string) (string, error) {
	name = strings.TrimSpace(name)
	if !validChromeProfileName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("%w: %q", ErrInvalidChromeProfile, name)
	}
	if baseDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		baseDir = filepath.Join(home, ".nullify", "agent", "chrome-profiles")
	}
	if err := os.MkdirAll(baseDir, dirPerm); err != nil {
		return "", fmt.Errorf("create chrome profiles dir: %w", err)
	}
	_ = os.Chmod(baseDir, dirPerm)
	dir := filepath.Join(baseDir, name)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return "", fmt.Errorf("create chrome profile %q: %w", name, err)
	}
	if err := os.Chmod(dir, dirPerm); err != nil {
		return "", fmt.Errorf("protect chrome profile %q: %w", name, err)
	}
	return dir, nil
}

// ResolveChromeProfile resolves a named Chrome profile from cfg.ChromeProfiles
// or ~/.nullify/agent/chrome-profiles/<name> with 0700 permissions.
func ResolveChromeProfile(name string, cfg Config) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil
	}
	if custom, ok := cfg.ChromeProfiles[name]; ok && strings.TrimSpace(custom) != "" {
		dir, err := filepath.Abs(strings.TrimSpace(custom))
		if err != nil {
			return "", fmt.Errorf("resolve chrome profile %q: %w", name, err)
		}
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return "", fmt.Errorf("create chrome profile %q: %w", name, err)
		}
		if err := os.Chmod(dir, dirPerm); err != nil {
			return "", fmt.Errorf("protect chrome profile %q: %w", name, err)
		}
		return dir, nil
	}
	return ChromeProfileDir(name, "")
}

// FindChrome returns a launcher with the first browser it finds.
// NULLIFY_CHROME names one explicitly, and NULLIFY_CHROME_PROFILE selects a
// persistent Chrome profile when set. A launcher with no browser still
// attaches to the browser of a session.
func FindChrome() *ChromeLauncher {
	return FindChromeWithProfile(os.Getenv("NULLIFY_CHROME_PROFILE"))
}

// FindChromeWithProfile returns a ChromeLauncher using profile when non-empty.
func FindChromeWithProfile(profile string) *ChromeLauncher {
	return &ChromeLauncher{Path: cdp.ChromePath(os.Getenv("NULLIFY_CHROME")), Profile: strings.TrimSpace(profile)}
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
	return l.openBrowser(ctx, "http://127.0.0.1:"+strconv.Itoa(port), false, emit, ended)
}

func (l *ChromeLauncher) openBrowser(ctx context.Context, targetURL string, interactive bool, emit func([]byte), ended func()) (StreamSource, error) {
	var (
		dir        string
		persistent bool
		err        error
	)
	if strings.TrimSpace(l.Profile) != "" {
		dir, err = ChromeProfileDir(l.Profile, l.ProfileBaseDir)
		persistent = true
	} else {
		dir, err = cdp.TempProfile(l.Path, "nullify-cdp-*")
	}
	if err != nil {
		return nil, fmt.Errorf("create browser profile: %w", err)
	}
	removeProfile := func() {
		if !persistent {
			_ = os.RemoveAll(dir)
		}
	}
	toChrome, chromeIn, err := os.Pipe()
	if err != nil {
		removeProfile()
		return nil, err
	}
	chromeOut, fromChrome, err := os.Pipe()
	if err != nil {
		_ = toChrome.Close()
		_ = chromeIn.Close()
		removeProfile()
		return nil, err
	}
	args := []string{"--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
		"--user-data-dir=" + dir, fmt.Sprintf("--window-size=%d,%d", screencastWidth, screencastHeight)}
	if !persistent {
		args = append(args, cdp.DisposableProfile)
	}
	cmd := exec.CommandContext(ctx, l.Path, append(args, "about:blank")...)
	cmd.ExtraFiles = []*os.File{toChrome, fromChrome}
	containBrowser(cmd)
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{toChrome, chromeIn, chromeOut, fromChrome} {
			_ = f.Close()
		}
		removeProfile()
		return nil, fmt.Errorf("start browser: %w", err)
	}
	_ = toChrome.Close()
	_ = fromChrome.Close()

	cleanup := func() {
		_ = chromeIn.Close()
		_ = chromeOut.Close()
		killBrowser(cmd)
		_ = cmd.Wait()
		removeProfile()
	}
	sc := newScreencast(interactive, emit, time.Now)
	sc.conn = cdp.NewConn(chromeOut, chromeIn, sc.event)
	sc.cleanup = cleanup
	var target struct {
		TargetID string `json:"targetId"`
	}
	if err := sc.conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": targetURL}, &target); err != nil {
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
// pages. If the session has no browser and no page was requested, it opens
// a blank browser with a temporary profile for this stream.
func (l *ChromeLauncher) Attach(ctx context.Context, ports []int, page func() string, interactive bool, emit func([]byte), ended func()) (StreamSource, error) {
	return l.attach(ctx, ports, page, interactive, emit, ended, nil)
}

// SessionBrowser keeps an agent and the viewers on the same browser and tab.
type SessionBrowser interface {
	Port(context.Context) (int, error)
	Page() string
	// AgentPage returns the tab of the agent, and gives the agent another one
	// when its tab closed.
	AgentPage(context.Context) (string, error)
	// SelectPage gives the agent another tab. It refuses the tab of a person.
	SelectPage(context.Context, string) error
	// OpenPersonTab returns the DevTools port and the page of a tab of a
	// person, which it opens when it is not open.
	OpenPersonTab(ctx context.Context, tab agentbrowser.PersonTab) (port int, page string, err error)
	ClosePersonTab(ctx context.Context, tab agentbrowser.PersonTab) error
	// Tabs lists the open tabs and does not start the browser.
	Tabs(ctx context.Context) (tabs []agentbrowser.Tab, agent string, running bool, err error)
}

// agentPage is the target of a cdp stream that follows the tab of the agent.
const agentPage = "page"

func attachSessionBrowser(ctx context.Context, b SessionBrowser, interactive bool, emit func([]byte), ended func()) (StreamSource, error) {
	port, err := b.Port(ctx)
	if err != nil {
		return nil, err
	}
	return (&ChromeLauncher{}).attach(ctx, []int{port}, b.Page, interactive, emit, ended, b)
}

func (l *ChromeLauncher) attach(ctx context.Context, ports []int, page func() string, interactive bool, emit func([]byte), ended func(), browser SessionBrowser) (StreamSource, error) {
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
		sc.browser = browser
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
	if l.Path != "" && page() == "" {
		ephemeral := ChromeLauncher{Path: l.Path}
		return ephemeral.openBrowser(ctx, "about:blank", interactive, emit, ended)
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
	// pinned means that the cast stays on its page.
	pinned bool
	// owner is the person who opened the page of a pinned cast, or "". Only that
	// person sends it input.
	owner   string
	cleanup func()
	frames  chan cdp.Message
	// inputs holds the viewer input until the page takes it: a page that
	// hangs takes none, and must not hold up the agent link.
	inputs chan browserInput
	// failed holds the last input that the page refused.
	failed chan error

	tabMu   sync.Mutex
	ctrlMu  sync.Mutex
	mu      sync.Mutex
	session string
	page    string
	browser SessionBrowser
	last    time.Time
	picture []byte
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
	sc.ctrlMu.Lock()
	defer sc.ctrlMu.Unlock()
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
	sc.hideLocked(ctx)
	sc.mu.Lock()
	sc.session = session
	sc.page = page
	sc.last = time.Time{}
	sc.mu.Unlock()
	return sc.startLocked(ctx)
}

// hide stops the cast of the current page, which can be gone.
func (sc *screencast) hide(ctx context.Context) {
	sc.ctrlMu.Lock()
	defer sc.ctrlMu.Unlock()
	sc.hideLocked(ctx)
}

func (sc *screencast) hideLocked(ctx context.Context) {
	sc.mu.Lock()
	session := sc.session
	sc.session = ""
	sc.mu.Unlock()
	if session != "" {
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

// showWanted casts the page want. When there is none, it casts the tab of the
// agent, or the first page of a browser that Nullify did not start.
func (sc *screencast) showWanted(ctx context.Context, want string) error {
	pages, err := sc.conn.Pages(ctx)
	if err != nil {
		return err
	}
	switch {
	case hasPage(pages, want):
	case sc.browser != nil:
		if want, err = sc.browser.AgentPage(ctx); err != nil {
			return err
		}
	case len(pages) == 0:
		return ErrNoSessionBrowser
	default:
		want = pages[0].ID
	}
	return sc.show(ctx, want)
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
			sc.tabMu.Lock()
			if want := page(); want != shown {
				if want == sc.activePage() || sc.showWanted(ctx, want) == nil {
					shown = want
				}
			}
			sc.tabMu.Unlock()
		}
	}
}

func (sc *screencast) startLocked(ctx context.Context) error {
	sc.mu.Lock()
	params := map[string]any{"format": "jpeg", "quality": sc.quality, "maxWidth": sc.width, "maxHeight": sc.width * screencastHeight / screencastWidth}
	session := sc.session
	sc.mu.Unlock()
	if session == "" {
		return nil
	}
	return sc.conn.Call(ctx, session, "Page.startScreencast", params, nil)
}

func (sc *screencast) restart(ctx context.Context) {
	sc.ctrlMu.Lock()
	defer sc.ctrlMu.Unlock()
	if session := sc.current(); session != "" {
		_ = sc.conn.Call(ctx, session, "Page.stopScreencast", nil, nil)
		_ = sc.startLocked(ctx)
	}
}

// event takes a frame off the read loop, and drops one that the cast has no
// time for.
func (sc *screencast) event(m cdp.Message) {
	if m.Method == "Page.javascriptDialogOpening" && sc.pinned {
		sc.dialog(m)
		return
	}
	if m.Method != "Page.screencastFrame" {
		return
	}
	select {
	case sc.frames <- m:
	default:
		go sc.ack(m)
	}
}

// frameLoop passes the newest picture on at the pace of the cap. It repeats the
// first pictures for firstOutput: a page that does not change draws once.
func (sc *screencast) frameLoop(ended func()) {
	repeat := time.NewTicker(tabsLook)
	defer repeat.Stop()
	started := sc.now()
	for {
		select {
		case <-sc.conn.Closed():
			ended()
			return
		case <-repeat.C:
			sc.mu.Lock()
			picture, idle := sc.picture, sc.now().Sub(sc.last) >= tabsLook
			sc.mu.Unlock()
			if idle && len(picture) > 0 {
				sc.emit(picture)
			}
			if sc.now().Sub(started) > firstOutput {
				repeat.Stop()
			}
		case m := <-sc.frames:
			sc.frame(sc.newest(m))
		}
	}
}

// newest waits until the pace allows a picture, and returns the last one that
// came by then.
func (sc *screencast) newest(m cdp.Message) cdp.Message {
	sc.mu.Lock()
	wait := frameInterval - sc.now().Sub(sc.last)
	sc.mu.Unlock()
	due := time.NewTimer(max(0, wait))
	defer due.Stop()
	for {
		select {
		case <-sc.conn.Closed():
			return m
		case <-due.C:
			return m
		case later := <-sc.frames:
			sc.ack(m)
			m = later
		}
	}
}

// dialog closes a dialog of the page, because a dialog stops the page, and
// tells the viewer what it said.
func (sc *screencast) dialog(m cdp.Message) {
	var dialog struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if json.Unmarshal(m.Params, &dialog) != nil {
		return
	}
	accept := dialog.Type == "alert" || dialog.Type == "beforeunload"
	sc.emitResult(m.Method, map[string]any{"type": dialog.Type, "message": clipLabel(dialog.Message, 1024), "accepted": accept})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), cdpCallTimeout)
		defer cancel()
		_ = sc.conn.Call(ctx, m.SessionID, "Page.handleJavaScriptDialog", map[string]any{"accept": accept}, nil)
	}()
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
		sc.picture = jpeg
	}
	sc.mu.Unlock()

	switch {
	case tooBig:
		sc.restart(ctx)
	case !tooSoon:
		sc.emit(jpeg)
	}
}

// browserInputs are the DevTools commands that an authorized interactive viewer
// may send: mouse, keys, text, touch, page navigation/history, and tab switching.
// Drag events and file chooser commands can expose local files, so they are refused.
var browserInputs = []string{
	"Input.dispatchMouseEvent",
	"Input.dispatchKeyEvent",
	"Input.insertText",
	"Input.dispatchTouchEvent",
	"Page.navigate",
	"Page.reload",
	"Page.getNavigationHistory",
	"Page.navigateToHistoryEntry",
	"Target.getTargets",
	"Target.activateTarget",
	"Target.createTarget",
	"Target.closeTarget",
}

// allowedNavigationURL permits http, https, and about:blank so a viewer cannot
// navigate a host browser to file:// or internal chrome:// resources.
func allowedNavigationURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return u.Host != ""
	case "about":
		return strings.EqualFold(u.Opaque, "blank")
	default:
		return false
	}
}

// errBrowserInputRefused means a viewer sent a DevTools command that is not
// mouse, key, text or touch input.
var errBrowserInputRefused = errors.New("this browser input is not allowed")

// errBrowserBusy means that the page takes no input now.
var errBrowserBusy = errors.New("the page does not take input")

// browserInput is one DevTools command that waits for the page.
type browserInput struct {
	method string
	params any
	// userID is the person who sent the command.
	userID string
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
			sc.tabMu.Lock()
			err := sc.applyInput(ctx, in)
			sc.tabMu.Unlock()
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

type safeNavigateParams struct {
	URL            string `json:"url"`
	Referrer       string `json:"referrer,omitempty"`
	TransitionType string `json:"transitionType,omitempty"`
	FrameID        string `json:"frameId,omitempty"`
}

// sanitizeNavigateParams strictly decodes Page.navigate parameters, rejecting
// unknown keys, duplicate keys, and case-variant keys (such as "URL" alongside
// "url"), validates the destination URL, and returns a freshly marshaled object.
func sanitizeNavigateParams(raw json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("navigate params must be a JSON object")
	}

	seen := map[string]bool{}
	var out safeNavigateParams
	hasURL := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("navigate param key must be a string")
		}
		lowerKey := strings.ToLower(key)
		if seen[lowerKey] {
			return nil, fmt.Errorf("duplicate navigate param %q", key)
		}
		seen[lowerKey] = true

		var val string
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("invalid navigate param %q: %w", key, err)
		}
		switch key {
		case "url":
			hasURL = true
			out.URL = strings.TrimSpace(val)
		case "referrer":
			out.Referrer = val
		case "transitionType":
			out.TransitionType = val
		case "frameId":
			out.FrameID = val
		default:
			return nil, fmt.Errorf("unsupported navigate param %q", key)
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("unterminated navigate params object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing data in navigate params")
	}
	if !hasURL || !allowedNavigationURL(out.URL) {
		return nil, errors.New("navigation url is not allowed")
	}
	sanitized, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(sanitized), nil
}

// errViewOnly means that a stream takes no input.
var errViewOnly = errors.New("this browser stream is view only")

// errOthersTab means that a tab takes no command from this person.
var errOthersTab = errors.New("the tab belongs to another person")

// Input sends one mouse, key, text or touch command from an authorized
// viewer.
func (sc *screencast) Input(actor agentwire.Actor, p []byte) error {
	if sc.owner != "" && sc.owner != actor.UserID {
		return errOthersTab
	}
	if !sc.interactive {
		return errViewOnly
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
	if sc.pinned && strings.HasPrefix(in.Method, "Target.") && in.Method != "Target.getTargets" {
		return fmt.Errorf("%w: %q on a stream that stays on its tab", errBrowserInputRefused, in.Method)
	}
	var params any
	if in.Method == "Target.createTarget" {
		sanitized, err := sanitizeNavigateParams(in.Params)
		if err != nil {
			return errBrowserInputRefused
		}
		var nav safeNavigateParams
		if json.Unmarshal(sanitized, &nav) != nil || nav.Referrer != "" || nav.TransitionType != "" || nav.FrameID != "" {
			return errBrowserInputRefused
		}
		params = nav.URL
	} else if in.Method == "Target.activateTarget" || in.Method == "Target.closeTarget" {
		var tab struct {
			TargetID string `json:"targetId"`
		}
		if json.Unmarshal(in.Params, &tab) != nil || tab.TargetID == "" {
			return errBrowserInputRefused
		}
		params = tab.TargetID
	} else if in.Method == "Page.navigate" {
		sanitized, err := sanitizeNavigateParams(in.Params)
		if err != nil {
			return fmt.Errorf("%w: %q", errBrowserInputRefused, in.Method)
		}
		params = sanitized
	} else if len(in.Params) > 0 {
		params = in.Params
	}
	return sc.queue(browserInput{method: in.Method, params: params, userID: actor.UserID})
}

// Resize sets the page viewport in CSS pixels.
func (sc *screencast) Resize(width, height int) error {
	if !sc.interactive {
		return errViewOnly
	}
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
