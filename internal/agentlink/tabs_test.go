package agentlink

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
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
