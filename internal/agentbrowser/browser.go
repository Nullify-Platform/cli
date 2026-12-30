// Package agentbrowser is the browser of a sandbox agent. The agent uses it
// through a set of tools, and a browser stream shows the same browser, so a
// person sees what the agent does and can take over.
package agentbrowser

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/cdp"
)

var (
	// ErrTakenOver means that a person controls the session, so the agent
	// cannot act in the browser.
	ErrTakenOver = errors.New("a person controls the browser now; wait until they give it back, and then take a new snapshot")
	// ErrNotStarted means that the browser did not start.
	ErrNotStarted = errors.New("the browser did not start")
	// ErrInput means that the arguments of a tool are not valid.
	ErrInput = errors.New("invalid input")
	// ErrUnknownTool means that the browser has no tool with the name.
	ErrUnknownTool = errors.New("unknown browser tool")
)

const (
	startTimeout = 20 * time.Second
	loadTimeout  = 15 * time.Second
	settleTime   = 250 * time.Millisecond
	loadPoll     = 100 * time.Millisecond
	windowSize   = "1280,800"
	portFile     = "DevToolsActivePort"
	maxNotes     = 10
)

// Options configures a Browser.
type Options struct {
	Guest bool
	// Path is the Chromium program.
	Path string
	// Profile names a persistent Chrome profile stored under
	// ~/.nullify/agent/chrome-profiles/<name>. Empty uses an ephemeral temp dir.
	Profile string
	// ProfileDir specifies an explicit persistent Chrome profile directory.
	// When set, it takes precedence over Profile and is preserved on Close.
	ProfileDir string
	// Held reports whether a person controls the session.
	Held func() bool
	Logf func(string)
}

var validProfileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ResolveProfileDir returns the persistent Chrome profile directory for name
// under ~/.nullify/agent/chrome-profiles/<name> with 0700 permissions.
func ResolveProfileDir(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !validProfileName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid chrome profile name %q", name)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	base := filepath.Join(home, ".nullify", "agent", "chrome-profiles")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", fmt.Errorf("create chrome profiles directory: %w", err)
	}
	_ = os.Chmod(base, 0o700)
	dir := filepath.Join(base, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create chrome profile %q: %w", name, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("protect chrome profile %q: %w", name, err)
	}
	return dir, nil
}

// Browser is one Chromium that starts on its first use. Its DevTools port is
// on the loopback interface only.
type Browser struct {
	opts Options

	// use lets one tool run at a time.
	use sync.Mutex

	mu     sync.Mutex
	run    *instance
	closed bool
}

// instance is one run of the Chromium process.
type instance struct {
	cmd        *exec.Cmd
	profile    string
	persistent bool
	port       int
	conn       *cdp.Conn
	exited     chan struct{}

	mu      sync.Mutex
	page    string
	session string
	notes   []string
	// people holds the owner of each tab that a person opened.
	people map[string]PersonTab
	// opened holds the place of each tab in the order in which they opened, and
	// places counts them.
	opened map[string]int
	places int

	// opening lets one tab of a person open at a time.
	opening sync.Mutex
}

// New returns a browser that is not started.
func New(o Options) *Browser { return &Browser{opts: o} }

// Port starts the browser when it does not run and returns its DevTools
// port.
func (b *Browser) Port(ctx context.Context) (int, error) {
	run, err := b.ensure(ctx)
	if err != nil {
		return 0, err
	}
	return run.port, nil
}

// Page returns the target id of the tab that the agent uses, or "" when the
// browser does not run.
func (b *Browser) Page() string {
	b.mu.Lock()
	run := b.run
	b.mu.Unlock()
	if run == nil {
		return ""
	}
	page, _ := run.current()
	return page
}

// AgentPage returns the tab that the agent uses. It gives the agent another
// tab when that one closed.
func (b *Browser) AgentPage(ctx context.Context) (string, error) {
	b.use.Lock()
	defer b.use.Unlock()
	run, err := b.ensure(ctx)
	if err != nil {
		return "", err
	}
	if err := run.keepTab(ctx); err != nil {
		return "", err
	}
	page, _ := run.current()
	return page, nil
}

// SelectPage makes the tab chosen by a viewer current for the agent. It refuses
// the tab of a person.
func (b *Browser) SelectPage(ctx context.Context, page string) error {
	b.use.Lock()
	defer b.use.Unlock()
	run, err := b.ensure(ctx)
	if err != nil {
		return err
	}
	if current, _ := run.current(); current == page {
		return nil
	}
	_, people, err := run.pages(ctx)
	if err != nil {
		return err
	}
	if _, taken := people[page]; taken {
		return ErrPersonTab
	}
	return run.show(ctx, page)
}

// Close stops the browser. It does not start again.
func (b *Browser) Close() {
	b.mu.Lock()
	run := b.run
	b.run, b.closed = nil, true
	b.mu.Unlock()
	if run != nil {
		run.stop()
	}
}

func (b *Browser) ensure(ctx context.Context) (*instance, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, fmt.Errorf("%w: the session ended", ErrNotStarted)
	}
	if b.run != nil {
		select {
		case <-b.run.exited:
		case <-b.run.conn.Closed():
		default:
			return b.run, nil
		}
		b.opts.Logf("the browser or its DevTools connection ended, so a new browser starts")
		b.run.stop()
		b.run = nil
	}

	profileDir, persistent, err := b.resolveProfile()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotStarted, err)
	}
	run, err := start(ctx, b.opts.Path, profileDir, persistent)
	if err != nil && b.opts.Guest && ctx.Err() == nil {
		b.opts.Logf(fmt.Sprintf("the browser did not start with its own sandbox (%v), so it starts without it inside the session sandbox", err))
		if !persistent {
			profileDir, persistent, err = b.resolveProfile()
		}
		if err == nil {
			run, err = start(ctx, b.opts.Path, profileDir, persistent, "--no-sandbox")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotStarted, err)
	}
	b.run = run
	return run, nil
}

func (b *Browser) resolveProfile() (string, bool, error) {
	if dir := strings.TrimSpace(b.opts.ProfileDir); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", false, fmt.Errorf("resolve the browser profile: %w", err)
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", false, fmt.Errorf("create the browser profile: %w", err)
		}
		if err := os.Chmod(abs, 0o700); err != nil {
			return "", false, fmt.Errorf("protect the browser profile: %w", err)
		}
		return abs, true, nil
	}
	if name := strings.TrimSpace(b.opts.Profile); name != "" {
		dir, err := ResolveProfileDir(name)
		if err != nil {
			return "", false, err
		}
		return dir, true, nil
	}
	dir, err := cdp.TempProfile(b.opts.Path, "nullify-browser-*")
	if err != nil {
		return "", false, fmt.Errorf("create the browser profile: %w", err)
	}
	return dir, false, nil
}

func start(ctx context.Context, path, profile string, persistent bool, extra ...string) (*instance, error) {
	if persistent {
		_ = os.Remove(filepath.Join(profile, portFile))
	}
	args := append([]string{"--headless=new", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--no-first-run", "--no-default-browser-check",
		"--disable-dev-shm-usage", "--user-data-dir=" + profile, "--window-size=" + windowSize,
		"--disable-background-timer-throttling", "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding"}, extra...)
	if !persistent {
		args = append(args, cdp.DisposableProfile)
	}
	cmd := exec.Command(path, append(args, "about:blank")...)
	ownGroup(cmd)
	if err := cmd.Start(); err != nil {
		if !persistent {
			_ = os.RemoveAll(profile)
		}
		return nil, err
	}
	run := &instance{cmd: cmd, profile: profile, persistent: persistent, exited: make(chan struct{}), people: map[string]PersonTab{}, opened: map[string]int{}}
	go func() {
		_ = cmd.Wait()
		close(run.exited)
	}()

	sctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := run.connect(sctx); err != nil {
		run.stop()
		return nil, err
	}
	return run, nil
}

// connect waits for the DevTools port and opens the first tab.
func (r *instance) connect(ctx context.Context) error {
	for {
		port, err := readPort(filepath.Join(r.profile, portFile))
		if err == nil {
			r.port = port
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.exited:
			return errors.New("the browser process ended")
		case <-time.After(loadPoll):
		}
	}

	conn, err := cdp.Dial(ctx, r.port, r.event)
	if err != nil {
		return err
	}
	r.conn = conn
	pages, err := conn.Pages(ctx)
	if err != nil {
		return err
	}
	if len(pages) == 0 {
		return errors.New("the browser has no tab")
	}
	return r.show(ctx, pages[0].ID)
}

func readPort(file string) (int, error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(line))
}

func (r *instance) stop() {
	if r.conn != nil {
		r.conn.Close()
	}
	killGroup(r.cmd)
	<-r.exited
	if !r.persistent {
		_ = os.RemoveAll(r.profile)
	}
}

func (r *instance) current() (page, session string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.page, r.session
}

// show makes page the tab that the tools use.
func (r *instance) show(ctx context.Context, page string) error {
	session, err := r.conn.Attach(ctx, page)
	if err != nil {
		return err
	}
	for _, domain := range []string{"Page.enable", "DOM.enable", "Accessibility.enable"} {
		if err := r.conn.Call(ctx, session, domain, nil, nil); err != nil {
			return err
		}
	}
	if err := r.conn.Call(ctx, "", "Target.activateTarget", map[string]any{"targetId": page}, nil); err != nil {
		return err
	}
	r.mu.Lock()
	previous := r.session
	r.page, r.session = page, session
	r.mu.Unlock()
	if previous != "" {
		_ = r.conn.Call(ctx, "", "Target.detachFromTarget", map[string]string{"sessionId": previous}, nil)
	}
	return nil
}

// agentPages returns the open tabs that no person opened.
func (r *instance) agentPages(ctx context.Context) ([]cdp.Page, error) {
	pages, people, err := r.pages(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(pages, func(p cdp.Page) bool {
		_, taken := people[p.ID]
		return taken
	}), nil
}

// keepTab moves to another tab when the current one closed, and opens one
// when only the tabs of people are left.
func (r *instance) keepTab(ctx context.Context) error {
	pages, err := r.agentPages(ctx)
	if err != nil {
		return err
	}
	current, _ := r.current()
	if slices.ContainsFunc(pages, func(p cdp.Page) bool { return p.ID == current }) {
		return nil
	}
	r.note("The tab that you used closed, so another one is current now.")
	if len(pages) > 0 {
		return r.show(ctx, pages[0].ID)
	}
	var opened struct {
		TargetID string `json:"targetId"`
	}
	if err := r.conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank", "newWindow": true}, &opened); err != nil {
		return err
	}
	return r.show(ctx, opened.TargetID)
}

// call runs a DevTools command in the current tab.
func (r *instance) call(ctx context.Context, method string, params, out any) error {
	_, session := r.current()
	return r.conn.Call(ctx, session, method, params, out)
}

// event closes a dialog that the page opens, because a dialog stops the
// page, and keeps a note of it for the agent.
func (r *instance) event(m cdp.Message) {
	if m.Method != "Page.javascriptDialogOpening" {
		return
	}
	var dialog struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if json.Unmarshal(m.Params, &dialog) != nil {
		return
	}
	accept := dialog.Type == "alert" || dialog.Type == "beforeunload"
	r.note(fmt.Sprintf("The page opened a %s dialog that says %q. It was closed with accept=%t.", dialog.Type, cut(dialog.Message, maxNameRunes), accept))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
		defer cancel()
		_ = r.conn.Call(ctx, m.SessionID, "Page.handleJavaScriptDialog", map[string]any{"accept": accept}, nil)
	}()
}

func (r *instance) note(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.notes) < maxNotes {
		r.notes = append(r.notes, text)
	}
}

func (r *instance) takeNotes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	notes := r.notes
	r.notes = nil
	return notes
}

// settle waits until the page is loaded, or until loadTimeout for a page
// that never finishes.
func (r *instance) settle(ctx context.Context) error {
	deadline := time.Now().Add(loadTimeout)
	for wait := settleTime; time.Now().Before(deadline); wait = loadPoll {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.exited:
			return cdp.ErrClosed
		case <-time.After(wait):
		}
		var ready struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		err := r.call(ctx, "Runtime.evaluate", map[string]any{"expression": "document.readyState", "returnByValue": true}, &ready)
		if err == nil && ready.Result.Value == "complete" {
			return nil
		}
	}
	r.note(fmt.Sprintf("The page did not finish loading in %s.", loadTimeout))
	return nil
}
