package agentlink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentbrowser"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/cdp"
)

const (
	// tabsLook is how often a tabs stream looks for a change.
	tabsLook = 500 * time.Millisecond
	// firstOutput is how long a source repeats its first output. Nullify drops
	// the output that comes before the person joined the stream.
	firstOutput = 5 * time.Second
)

var errTabClosed = errors.New("the tab is not open")

// sessionBrowser returns the managed browser of a session, or nil when it has
// none.
func (l *Link) sessionBrowser(local string) (SessionBrowser, error) {
	host, ok := l.opts.Local.(interface {
		SessionBrowser(string) (SessionBrowser, error)
	})
	if !ok {
		return nil, nil
	}
	return host.SessionBrowser(local)
}

// personTab is the source of a browser stream: a tab of one person.
type personTab struct {
	*screencast
	browser SessionBrowser
	tab     agentbrowser.PersonTab
	ended   func()
	// logf reports a tab that did not close.
	logf func(string, ...any)
	once sync.Once
}

func openPersonTab(ctx context.Context, b SessionBrowser, tab agentbrowser.PersonTab, emit func([]byte), ended, gone func(), logf func(string, ...any)) (StreamSource, error) {
	port, page, err := b.OpenPersonTab(ctx, tab)
	if err != nil {
		return nil, err
	}
	sc, err := attachPage(ctx, port, page, tab.UserID, true, emit, ended, gone)
	if err != nil {
		return nil, err
	}
	return &personTab{screencast: sc, browser: b, tab: tab, ended: ended, logf: logf}, nil
}

// End closes the tab.
func (t *personTab) End() {
	t.once.Do(func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), cdpCallTimeout)
			defer cancel()
			if err := t.browser.ClosePersonTab(ctx, t.tab); err != nil {
				t.logf("agent link: close tab %s: %v", t.tab.N, err)
			}
			t.ended()
		}()
	})
}

// attachPage casts one page and stays on it. owner is the person who opened the
// page, or "". closed is called when the page closes, and gone when the browser
// ends.
func attachPage(ctx context.Context, port int, page, owner string, interactive bool, emit func([]byte), closed, gone func()) (*screencast, error) {
	sc := newScreencast(interactive, emit, time.Now)
	sc.pinned, sc.owner = true, owner
	conn, err := cdp.Dial(ctx, port, sc.event)
	if err != nil {
		return nil, err
	}
	sc.conn = conn
	pages, err := conn.Pages(ctx)
	if err == nil && !hasPage(pages, page) {
		err = fmt.Errorf("%w: %s", errTabClosed, page)
	}
	if err == nil {
		err = sc.show(ctx, page)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	fctx, stop := context.WithCancel(context.Background())
	sc.cleanup = func() {
		stop()
		go sc.detach()
	}
	go sc.frameLoop(gone)
	go sc.inputLoop()
	go sc.watchPage(fctx, page, closed)
	return sc, nil
}

func hasPage(pages []cdp.Page, id string) bool {
	return slices.ContainsFunc(pages, func(p cdp.Page) bool { return p.ID == id })
}

// watchPage calls closed when the page is no longer open.
func (sc *screencast) watchPage(ctx context.Context, page string, closed func()) {
	t := time.NewTicker(followInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sc.conn.Closed():
			return
		case <-t.C:
			if pages, err := sc.conn.Pages(ctx); err == nil && !hasPage(pages, page) {
				closed()
				return
			}
		}
	}
}

// tabsSource is the source of a tabs stream: it tells one person which shells
// and browser tabs a session has.
type tabsSource struct {
	link   *Link
	local  string
	userID string
	emit   func([]byte)
	asks   chan agentwire.TabsRequest
	stop   context.CancelFunc
}

func (l *Link) openTabs(local, userID string, emit func([]byte)) StreamSource {
	ctx, stop := context.WithCancel(context.Background())
	t := &tabsSource{link: l, local: local, userID: userID, emit: emit, asks: make(chan agentwire.TabsRequest, 16), stop: stop}
	go t.run(ctx)
	return t
}

// Input takes one request.
func (t *tabsSource) Input(_ agentwire.Actor, p []byte) error {
	req, err := agentwire.DecodeTabsRequest(p)
	if err != nil {
		return err
	}
	select {
	case t.asks <- req:
		return nil
	default:
		return errBrowserBusy
	}
}

// Resize does nothing: a list has no size.
func (t *tabsSource) Resize(int, int) error { return nil }

// Close stops the list.
func (t *tabsSource) Close() { t.stop() }

func (t *tabsSource) run(ctx context.Context) {
	tick := time.NewTicker(tabsLook)
	defer tick.Stop()
	started := time.Now()
	last := ""
	for {
		var reply *agentwire.TabsReply
		select {
		case <-ctx.Done():
			return
		case req := <-t.asks:
			reply = &agentwire.TabsReply{ID: req.ID, Error: t.apply(ctx, req)}
		case <-tick.C:
		}
		state, err := t.state(ctx)
		if err != nil {
			t.link.logf("agent link: list the tabs of session %s: %v", t.local, err)
			if reply == nil {
				continue
			}
		}
		state.Reply = reply
		raw := encodeTabs(state)
		if string(raw) != last || time.Since(started) < firstOutput {
			t.emit(raw)
		}
		state.Reply = nil
		last = string(encodeTabs(state))
	}
}

func (t *tabsSource) apply(ctx context.Context, req agentwire.TabsRequest) string {
	var err error
	switch req.Op {
	case agentwire.TabsShellClose:
		err = t.link.opts.Local.EndShell(t.local, t.userID, req.Target)
	case agentwire.TabsBrowserClose:
		var b SessionBrowser
		if b, err = t.link.sessionBrowser(t.local); err == nil && b != nil {
			err = b.ClosePersonTab(ctx, agentbrowser.PersonTab{UserID: t.userID, N: req.Target})
		}
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func (t *tabsSource) state(ctx context.Context) (agentwire.TabsState, error) {
	state := agentwire.TabsState{Shells: []agentwire.ShellTab{}, Browser: agentwire.BrowserTabs{Tabs: []agentwire.BrowserTab{}},
		Limits: agentwire.TabsLimits{Shells: agentwire.MaxShellsPerPerson, Tabs: agentwire.MaxTabsPerPerson}}
	for _, sh := range t.link.opts.Local.Shells(t.local, t.userID) {
		sh.Title = clipLabel(sh.Title, agentwire.MaxTabTitleBytes)
		state.Shells = append(state.Shells, sh)
	}

	b, err := t.link.sessionBrowser(t.local)
	if err != nil || b == nil {
		return state, err
	}
	state.Browser.Offered = true
	tabs, agent, running, err := b.Tabs(ctx)
	if err != nil {
		return state, err
	}
	state.Browser.Running, state.Browser.AgentTab = running, agent
	for _, tab := range tabs {
		out := agentwire.BrowserTab{TargetID: tab.ID, Title: clipLabel(tab.Title, agentwire.MaxTabTitleBytes), URL: clipLabel(tab.URL, agentwire.MaxTabURLBytes)}
		if tab.Person.UserID == t.userID {
			out.Target = tab.Person.N
		}
		state.Browser.Tabs = append(state.Browser.Tabs, out)
	}
	return state, nil
}

// encodeTabs returns the state as one frame. It keeps the tabs of the person
// first when not every tab fits.
func encodeTabs(state agentwire.TabsState) []byte {
	slices.SortStableFunc(state.Browser.Tabs, func(a, b agentwire.BrowserTab) int {
		return boolRank(a.Target != "" || a.TargetID == state.Browser.AgentTab) - boolRank(b.Target != "" || b.TargetID == state.Browser.AgentTab)
	})
	state.Browser.Tabs = state.Browser.Tabs[:min(len(state.Browser.Tabs), agentwire.MaxBrowserTabs)]
	for {
		raw, err := json.Marshal(state)
		if err == nil && len(raw) <= agentwire.MaxStreamDataBytes {
			return raw
		}
		if len(state.Browser.Tabs) == 0 {
			return mustRaw(agentwire.TabsState{Reply: state.Reply, Limits: state.Limits})
		}
		state.Browser.Tabs = state.Browser.Tabs[:len(state.Browser.Tabs)-1]
	}
}

func boolRank(first bool) int {
	if first {
		return 0
	}
	return 1
}
