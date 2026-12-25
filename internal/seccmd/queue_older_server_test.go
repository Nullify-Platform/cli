package seccmd

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

func TestActionsReadOlderServer(t *testing.T) {
	const (
		question = `{"id":"A1","kind":"QUESTION","title":"Who owns it?"}`
		request  = `{"id":"A2","kind":"AGENT_REQUEST","title":"Run it?","viewerCan":{"drive":true,"answer":true,"cancel":true}}`
	)
	c := api.NewClient("example.invalid", "token", nil, api.WithHTTPClient(&http.Client{Transport: queueTransport(func(req *http.Request) string {
		if req.URL.Path == "/manager/action-items/A2" {
			return `{"actionItem":` + request + `}`
		}
		return `{"actionItems":[` + question + `,` + request + `],"numItems":2}`
	})}))

	list, err := ListActions(t.Context(), c, Page{1, 10}, "", "")
	require.NoError(t, err)
	require.Contains(t, list.Text, "Who owns it?")
	require.Contains(t, list.Text, "Run it?")
	require.NotContains(t, string(list.Data), "viewerCan")

	item, err := GetAction(t.Context(), c, "A2")
	require.NoError(t, err)
	require.Contains(t, item.Text, "Run it?")
	require.NotContains(t, string(item.Data), "viewerCan")
}
