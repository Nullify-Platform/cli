package agentlink

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nullify-platform/cli/internal/agentbrowser"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/cdp"
	"github.com/stretchr/testify/require"
)

func TestTabInputs(t *testing.T) {
	for _, raw := range []string{
		`{"method":"Target.createTarget","params":{"url":"file:///etc/passwd"}}`,
		`{"method":"Target.createTarget","params":{"url":"about:blank","browserContextId":"other"}}`,
		`{"method":"Target.createTarget","params":{"url":"https://example.com","url":"javascript:alert(1)"}}`,
		`{"method":"Target.closeTarget","params":{}}`,
		`{"method":"Target.activateTarget","params":{"targetId":false}}`,
	} {
		sc := newScreencast(true, func([]byte) {}, time.Now)
		require.ErrorIs(t, sc.Input(agentwire.Actor{}, []byte(raw)), errBrowserInputRefused)
	}
}

func TestSessionBrowserTabs(t *testing.T) {
	path := os.Getenv("NULLIFY_CHROME")
	if path == "" {
		t.Skip("set NULLIFY_CHROME to run the browser integration test")
	}
	ctx, stop := context.WithTimeout(t.Context(), 25*time.Second)
	defer stop()
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintln(w, "<title>shared</title><h1>shared content</h1><script>setInterval(() => document.body.style.background = document.body.style.background === 'red' ? 'white' : 'red', 300)</script>")
	}))
	defer svc.Close()
	browser := agentbrowser.New(agentbrowser.Options{Path: path, Held: func() bool { return false }, Logf: func(msg string) { t.Log(msg) }})
	defer browser.Close()
	results := make(chan []byte, 16)
	frames := make(chan bool, 1)
	attach := func() StreamSource {
		src, err := attachSessionBrowser(ctx, browser, true, func(raw []byte) {
			if len(raw) > 0 && raw[0] == '{' {
				results <- raw
			} else {
				select {
				case frames <- true:
				default:
				}
			}
		}, func() {})
		require.NoError(t, err)
		return src
	}
	src := attach()
	defer func() { src.Close() }()
	select {
	case <-frames:
	case <-ctx.Done():
		t.Fatal("no frame at start")
	}
	type tabs struct {
		Active string     `json:"activeTargetId"`
		Pages  []cdp.Page `json:"targetInfos"`
	}
	call := func(method string, params map[string]string) tabs {
		t.Helper()

		require.NoError(t, src.Input(agentwire.Actor{}, mustRaw(map[string]any{"method": method, "params": params})))
		select {
		case err := <-src.(*screencast).failed:
			t.Fatal(err)
			return tabs{}
		case raw := <-results:
			var reply struct {
				Method string
				Result tabs
			}
			require.NoError(t, json.Unmarshal(raw, &reply))
			require.Equal(t, "Target.getTargets", reply.Method)
			require.Equal(t, browser.Page(), reply.Result.Active)
			return reply.Result
		case <-ctx.Done():
			t.Fatalf("no result for %s", method)
			return tabs{}
		}
	}
	first := call("Target.getTargets", nil)
	require.Len(t, first.Pages, 1)
	second := call("Target.createTarget", map[string]string{"url": svc.URL})
	require.Len(t, second.Pages, 2)
	require.NotEqual(t, first.Active, second.Active)
	require.Eventually(t, func() bool {
		snap, err := browser.Call(ctx, "browser_snapshot", json.RawMessage("{}"))
		return err == nil && strings.Contains(snap.Text, "shared content")
	}, 5*time.Second, 100*time.Millisecond)
	for range 7 {
		select {
		case <-frames:
		case <-time.After(3 * time.Second):
			t.Fatal("screencast stopped while the page was changing")
		}
	}
	src.Close()
	src = attach()
	require.Equal(t, second.Active, call("Target.getTargets", nil).Active)
	require.Equal(t, first.Active, call("Target.activateTarget", map[string]string{"targetId": first.Active}).Active)
	require.Equal(t, second.Active, call("Target.closeTarget", map[string]string{"targetId": first.Active}).Active)
	last := call("Target.closeTarget", map[string]string{"targetId": second.Active})
	require.NotEmpty(t, last.Active)
	require.NotEqual(t, second.Active, last.Active)
}

// listedBrowser is a browser with tabs that runs no Chrome.
type listedBrowser struct {
	SessionBrowser
	mu   sync.Mutex
	tabs []agentbrowser.Tab
}

func (b *listedBrowser) Tabs(context.Context) ([]agentbrowser.Tab, string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.tabs), "agent", true, nil
}

func (b *listedBrowser) ClosePersonTab(_ context.Context, tab agentbrowser.PersonTab) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tabs = slices.DeleteFunc(b.tabs, func(t agentbrowser.Tab) bool { return t.Person == tab })
	return nil
}

type localWithBrowser struct {
	*fakeLocal
	browser SessionBrowser
}

func (l localWithBrowser) SessionBrowser(string) (SessionBrowser, error) { return l.browser, nil }

func TestTabsStreamListsWhatAPersonMayUse(t *testing.T) {
	const agentTab = "agent"
	tests := []struct {
		name       string
		ask        string
		wantShells []string
		wantTabs   []agentwire.BrowserTab
		wantReply  *agentwire.TabsReply
	}{
		{name: "the list at the start", wantShells: []string{"1", "2"},
			wantTabs: []agentwire.BrowserTab{{TargetID: agentTab, Title: "Docs"}, {Target: "1", TargetID: "mine"}, {TargetID: "theirs"}}},
		{name: "a person closes a shell", ask: `{"id":"a","op":"shell.close","target":"1"}`, wantShells: []string{"2"}, wantReply: &agentwire.TabsReply{ID: "a"},
			wantTabs: []agentwire.BrowserTab{{TargetID: agentTab, Title: "Docs"}, {Target: "1", TargetID: "mine"}, {TargetID: "theirs"}}},
		{name: "a person closes the tab with that number, not the one of another person", ask: `{"id":"b","op":"tab.close","target":"1"}`,
			wantShells: []string{"1", "2"}, wantReply: &agentwire.TabsReply{ID: "b"},
			wantTabs: []agentwire.BrowserTab{{TargetID: agentTab, Title: "Docs"}, {TargetID: "theirs"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local := newFakeLocal(nil, nil)
				local.shells = map[string][]agentwire.ShellTab{"me": {{Target: "1"}, {Target: "2"}}, "other": {{Target: "3"}}}
				browser := &listedBrowser{tabs: []agentbrowser.Tab{
					{Page: cdp.Page{ID: "theirs"}, Person: agentbrowser.PersonTab{UserID: "other", N: "1"}},
					{Page: cdp.Page{ID: agentTab, Title: "Docs"}},
					{Page: cdp.Page{ID: "mine"}, Person: agentbrowser.PersonTab{UserID: "me", N: "1"}},
				}}
				frames := make(chan []byte, 64)
				link := New(Options{Creds: Guest{SessionID: "remote-1"}, Local: localWithBrowser{fakeLocal: local, browser: browser}})
				src := link.openTabs("work-1", "me", func(p []byte) { frames <- p })
				defer src.Close()
				for _, ask := range slices.DeleteFunc([]string{tt.ask}, func(s string) bool { return s == "" }) {
					require.ErrorIs(t, src.Input(agentwire.Actor{UserID: "me"}, []byte(ask)), nil)
				}

				var state agentwire.TabsState
				require.ErrorIs(t, json.Unmarshal(<-frames, &state), nil)

				shells := []string{}
				for _, sh := range state.Shells {
					shells = append(shells, sh.Target)
				}
				require.Equal(t, tt.wantShells, shells)
				require.ElementsMatch(t, tt.wantTabs, state.Browser.Tabs)
				require.Equal(t, tt.wantReply, state.Reply)
				require.Equal(t, agentTab, state.Browser.AgentTab)
			})
		})
	}
}

// A person has tabs of their own beside the agent: their input never moves the
// agent, and the tab closes with End.
func TestPersonTabsLeaveTheAgentAlone(t *testing.T) {
	path := os.Getenv("NULLIFY_CHROME")
	if path == "" {
		t.Skip("set NULLIFY_CHROME to run the browser integration test")
	}
	ctx, stop := context.WithTimeout(t.Context(), 25*time.Second)
	defer stop()
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintln(w, "<title>mine</title><h1>page of a person</h1>")
	}))
	defer svc.Close()
	browser := agentbrowser.New(agentbrowser.Options{Path: path, Held: func() bool { return false }, Logf: func(msg string) { t.Log(msg) }})
	defer browser.Close()
	_, err := browser.Port(ctx)
	require.NoError(t, err)
	agent := browser.Page()

	frames, ended := make(chan bool, 64), make(chan struct{})
	tab := agentbrowser.PersonTab{UserID: "me", N: "1"}
	src, err := openPersonTab(ctx, browser, tab, func([]byte) {
		select {
		case frames <- true:
		default:
		}
	}, func() { close(ended) }, func() {}, t.Logf)
	require.NoError(t, err)
	defer src.Close()
	require.NoError(t, src.Input(agentwire.Actor{UserID: "me"}, mustRaw(map[string]any{"method": "Page.navigate", "params": map[string]string{"url": svc.URL}})))

	require.Eventually(t, func() bool {
		tabs, now, running, err := browser.Tabs(ctx)
		return err == nil && running && now == agent && slices.ContainsFunc(tabs, func(open agentbrowser.Tab) bool { return open.Person == tab && open.Title == "mine" })
	}, 10*time.Second, 100*time.Millisecond)
	require.True(t, <-frames)
	require.Equal(t, agent, browser.Page())

	src.(EndableSource).End()
	<-ended
	require.Eventually(t, func() bool {
		tabs, _, _, err := browser.Tabs(ctx)
		return err == nil && len(tabs) == 1 && tabs[0].ID == agent
	}, 5*time.Second, 100*time.Millisecond)
}

// Chrome lists the tab that was used last first.
func TestBrowserTabsKeepTheOrderInWhichTheyOpened(t *testing.T) {
	ctx, browser, agent, first := openPersonal(t)
	want := []string{agent, first}
	for _, n := range []string{"3", "2"} {
		_, page, err := browser.OpenPersonTab(ctx, agentbrowser.PersonTab{UserID: "owner", N: n})
		require.ErrorIs(t, err, nil)
		want = append(want, page)
	}
	_, _, err := browser.OpenPersonTab(ctx, agentbrowser.PersonTab{UserID: "owner", N: "1"})
	require.ErrorIs(t, err, nil)

	tabs, _, _, err := browser.Tabs(ctx)

	require.ErrorIs(t, err, nil)
	got := []string{}
	for _, tab := range tabs {
		got = append(got, tab.ID)
	}
	require.Equal(t, want, got)
}

// openPersonal returns a browser with a tab of "owner" beside the tab of the
// agent.
func openPersonal(t *testing.T) (ctx context.Context, browser *agentbrowser.Browser, agent, personal string) {
	t.Helper()
	path := os.Getenv("NULLIFY_CHROME")
	if path == "" {
		t.Skip("set NULLIFY_CHROME to run the browser integration test")
	}
	ctx, stop := context.WithTimeout(t.Context(), 40*time.Second)
	t.Cleanup(stop)
	browser = agentbrowser.New(agentbrowser.Options{Path: path, Held: func() bool { return false }, Logf: func(msg string) { t.Log(msg) }})
	t.Cleanup(browser.Close)
	_, personal, err := browser.OpenPersonTab(ctx, agentbrowser.PersonTab{UserID: "owner", N: "1"})
	require.ErrorIs(t, err, nil)
	return ctx, browser, browser.Page(), personal
}

func TestOnlyThePersonOfATabDrivesIt(t *testing.T) {
	tests := []struct {
		name, by, wantURL string
		wantErr, wantSize error
	}{
		{name: "the person who opened it", by: "owner", wantURL: "http://127.0.0.1:9/next"},
		{name: "another driver", by: "other", wantURL: "about:blank", wantErr: errOthersTab, wantSize: errViewOnly},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, browser, _, personal := openPersonal(t)
			mux := &streamMux{l: New(Options{Creds: Guest{SessionID: "remote-1"}, CDP: &ChromeLauncher{}, Local: localWithBrowser{fakeLocal: newFakeLocal(nil, nil), browser: browser}})}
			src, err := mux.source(ctx, &stream{local: "work-1", chunks: make(chan chunk, 1024), drained: make(chan struct{})}, agentwire.StreamOpen{Open: agentwire.Open{Kind: agentwire.StreamCDP, Target: personal}, Interactive: true, Actor: agentwire.Actor{UserID: tt.by}})
			require.ErrorIs(t, err, nil)
			defer src.Close()

			require.ErrorIs(t, src.Input(agentwire.Actor{UserID: tt.by}, []byte(`{"method":"Page.navigate","params":{"url":"http://127.0.0.1:9/next"}}`)), tt.wantErr)
			require.ErrorIs(t, src.Resize(800, 600), tt.wantSize)

			require.Eventually(t, func() bool {
				tabs, _, _, err := browser.Tabs(ctx)
				return err == nil && slices.ContainsFunc(tabs, func(tab agentbrowser.Tab) bool { return tab.ID == personal && tab.URL == tt.wantURL })
			}, 10*time.Second, 50*time.Millisecond)
		})
	}
}

func TestTheAgentNeverGetsThePersonalTab(t *testing.T) {
	const agentTab, personalTab = "agent", "personal"
	tests := []struct {
		name, method, tab, by string
		wantErr               error
		wantMoved             bool
	}{
		{name: "another driver activates it", method: "Target.activateTarget", tab: personalTab, by: "other", wantErr: errOthersTab},
		{name: "its person activates it", method: "Target.activateTarget", tab: personalTab, by: "owner", wantErr: agentbrowser.ErrPersonTab},
		{name: "another driver closes it", method: "Target.closeTarget", tab: personalTab, by: "other", wantErr: errOthersTab},
		{name: "the tab of the agent closes", method: "Target.closeTarget", tab: agentTab, by: "other", wantMoved: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, browser, agent, personal := openPersonal(t)
			src, err := attachSessionBrowser(ctx, browser, true, func([]byte) {}, func() {})
			require.ErrorIs(t, err, nil)
			defer src.Close()

			err = src.(*screencast).applyInput(ctx, browserInput{method: tt.method, params: map[string]string{agentTab: agent, personalTab: personal}[tt.tab], userID: tt.by})

			require.ErrorIs(t, err, tt.wantErr)
			require.NotEqual(t, personal, browser.Page())
			require.Equal(t, tt.wantMoved, browser.Page() != agent)
			tabs, _, _, err := browser.Tabs(ctx)
			require.ErrorIs(t, err, nil)
			require.True(t, slices.ContainsFunc(tabs, func(tab agentbrowser.Tab) bool { return tab.ID == personal && tab.Person.UserID == "owner" }))
		})
	}
}

func TestTheAgentGetsANewTabWhenItsOwnCloses(t *testing.T) {
	ctx, browser, agent, personal := openPersonal(t)
	src, err := openPersonTab(ctx, browser, agentbrowser.PersonTab{UserID: "owner", N: "1"}, func([]byte) {}, func() {}, func() {}, t.Logf)
	require.ErrorIs(t, err, nil)
	defer src.Close()
	sc := src.(*personTab).screencast
	popup := `window.open("about:blank#popup", "_blank", "noopener")`
	require.ErrorIs(t, sc.conn.Call(ctx, sc.current(), "Runtime.evaluate", map[string]any{"expression": popup, "userGesture": true}, nil), nil)
	require.Eventually(t, func() bool {
		tabs, _, _, err := browser.Tabs(ctx)
		return err == nil && len(tabs) == 3
	}, 10*time.Second, 50*time.Millisecond)
	require.ErrorIs(t, sc.conn.Call(ctx, "", "Target.closeTarget", map[string]string{"targetId": agent}, nil), nil)
	require.Eventually(t, func() bool {
		tabs, _, _, err := browser.Tabs(ctx)
		return err == nil && len(tabs) == 2
	}, 10*time.Second, 50*time.Millisecond)

	shown, err := browser.Call(ctx, "browser_snapshot", json.RawMessage(`{}`))

	require.ErrorIs(t, err, nil)
	require.Contains(t, shown.Text, "Tab 1 (current)")
	require.NotContains(t, shown.Text, "Tab 2")
	tabs, now, _, err := browser.Tabs(ctx)
	require.ErrorIs(t, err, nil)
	owners := map[string]string{}
	for _, tab := range tabs {
		owners[tab.ID+" "+tab.URL] = tab.Person.UserID
	}
	require.Len(t, owners, 3)
	require.Equal(t, "", owners[now+" about:blank"])
	require.Equal(t, "owner", owners[personal+" about:blank"])
	_, err = browser.Call(ctx, "browser_select_tab", json.RawMessage(`{"tab":2}`))
	require.ErrorIs(t, err, agentbrowser.ErrInput)
}
