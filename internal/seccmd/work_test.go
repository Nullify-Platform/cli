package seccmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

func TestActionPageReads(t *testing.T) {
	var calls []string
	transport := queueTransport(func(req *http.Request) string {
		require.Equal(t, http.MethodGet, req.Method)
		q := req.URL.Query()
		if strings.HasSuffix(req.URL.Path, "/A-1") {
			calls = append(calls, "detail")
			return `{"actionItem":{"id":"A-1","detailedQuestion":"The release candidate has completed the build checks. Is the package ready for publication?","findings":[{"findingId":"F-1","title":"Fix the build"}],"pullRequests":[{"url":"https://example.invalid/file?sig=sensitive"}]}}`
		}
		require.Equal(t, "Payments", q.Get("teamId"))
		require.Equal(t, "2", q.Get("pageSize"))
		calls = append(calls, q.Get("state")+q.Get("page"))
		if q.Get("state") == "snoozed" {
			return `{"numItems":0}`
		}
		return `{"actionItems":[{"id":"A-1","title":"Question","blocked":true,"callerMayDecide":false},{"id":"../invalid","callerMayDecide":true}],"numItems":4}`
	})
	c := api.NewClient("example.invalid", "token", nil, api.WithHTTPClient(&http.Client{Transport: transport}))
	v, err := ListActions(t.Context(), c, Page{1, 2}, "Payments", "")
	require.NoError(t, err)
	p := v.work
	require.True(t, p.More)
	require.Equal(t, "View only", p.Items[0].Context)
	require.Equal(t, "Blocked", p.Items[0].Status)
	require.Equal(t, "You may decide", p.Items[1].Context)
	_, err = p.Items[1].Open(t.Context())
	require.ErrorIs(t, err, ErrUnreadableResponse)
	detail, err := p.Items[0].Open(t.Context())
	require.NoError(t, err)
	require.Contains(t, detail, "ready for publication?")
	require.Contains(t, detail, "Decision permission unknown")
	require.Contains(t, detail, "F-1")
	require.NotContains(t, detail, "sensitive")
	p, err = p.Load(t.Context(), 2, p.NextState)
	require.NoError(t, err)
	require.False(t, p.More)
	p, err = p.Load(t.Context(), 1, p.NextState)
	require.NoError(t, err)
	require.Empty(t, p.Items)
	require.Equal(t, "waiting", p.NextState)
	require.Equal(t, []string{"waiting1", "detail", "active2", "snoozed1"}, calls)
}

func TestCampaignPageReads(t *testing.T) {
	transport := queueTransport(func(req *http.Request) string {
		require.Equal(t, http.MethodGet, req.Method)
		switch req.URL.Path {
		case "/manager/campaigns":
			return `{"campaigns":[{"id":"first"},{"id":"other"}],"numItems":2}`
		case "/manager/campaigns/first", "/manager/campaigns/other":
			return `{"campaign":{"id":"first","title":"Update packages"},"mappedFindings":[{"status":"IN_PROGRESS","hasOpenTicket":true},{"status":"BACKLOG","hasOpenAutoFixPR":true},{"status":"RESOLVED"},{"status":"UNKNOWN"}]}`
		default:
			t.Fatal(req.URL)
			return ""
		}
	})
	c := api.NewClient("example.invalid", "token", nil, api.WithHTTPClient(&http.Client{Transport: transport}))
	v, err := ListCampaigns(t.Context(), c)
	require.NoError(t, err)
	text, err := v.work.Items[0].Open(t.Context())
	require.NoError(t, err)
	require.Contains(t, text, "4 mapped findings · 1 backlog · 1 in progress · 1 resolved · 1 other")
	require.Contains(t, text, "1 finding with an open ticket")
	require.Contains(t, text, "1 finding with an open autofix PR")
	_, err = v.work.Items[1].Open(t.Context())
	require.ErrorIs(t, err, ErrUnreadableResponse)
}
