package seccmd

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSearchCombinesSources(t *testing.T) {
	secret := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"
	f := &fakeAPI{routes: []route{
		ok("POST", "/context/memories/search", `{"results":[{"memory":{"id":"m1","memoryType":"DISCOVERY","content":"internal vpn"}}]}`),
		ok("GET", "/context/asset-graph/retrieve", `{"results":[{"nodeId":"n1","nodeKind":"repository","text":"payments\u001b[2J"}]}`),
		ok("POST", "/admin/findings", searchFixRow),
		ok("POST", "/context/vault/search", `{"results":[{"documentId":"d1","fileName":"guide","text":"deploy via `+secret+`"}]}`),
	}}
	view, err := Search(t.Context(), f.client(), "payments service")
	require.NoError(t, err)
	var sections []searchSection
	require.NoError(t, json.Unmarshal(view.Data, &sections))
	require.Len(t, sections, 4)
	for i, id := range []string{"m1", "n1", searchFixID, "d1"} {
		require.Len(t, sections[i].Results, 1)
		require.Equal(t, id, sections[i].Results[0].ID)
		require.Contains(t, view.Text, id)
	}
	require.Equal(t, "payments", sections[1].Results[0].Text)
	require.NotContains(t, string(view.Data), secret)
	require.NotContains(t, view.Text, secret)
	require.Len(t, f.calls, 4)
	require.Contains(t, strings.Join(f.bodies, ""), `"search":"payments service"`)
}

func TestSearchPartialAndFailed(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("POST", "/admin/findings", noFindings),
		{method: "POST", path: "/context/vault/search", status: http.StatusForbidden, body: `{"error":"insufficient permissions"}`},
	}}
	v, err := f.service("", "").search(t.Context(), "payments service")
	require.NoError(t, err)
	require.Contains(t, v.Text, "Findings · 0")
	require.Contains(t, v.Text, "Documents · Permission denied")
	require.Contains(t, v.Text, "Assets · Unavailable")
	_, err = Search(t.Context(), (&fakeAPI{}).client(), "payments service")
	require.ErrorIs(t, err, errSearchUnavailable)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = Search(ctx, f.client(), "payments service")
	require.ErrorIs(t, err, context.Canceled)
}

func TestSearchRejectsBeforeCallingAPI(t *testing.T) {
	f := &fakeAPI{}
	for _, q := range []string{"", " ab ", "你好", strings.Repeat("x", 513), "https://example.org/?X-Amz-Signature=abc"} {
		_, err := Search(t.Context(), f.client(), q)
		require.ErrorIs(t, err, ErrUsage)
	}
	require.Empty(t, f.calls)
}

func TestSearchKeepsLongCodeLocations(t *testing.T) {
	location := "acme/payments/" + strings.Repeat("subdir/", 56) + "service.go:1-64 @" + strings.Repeat("a", 40)
	f := &fakeAPI{routes: []route{
		ok("GET", "/context/asset-graph/retrieve", `{"results":[{"nodeId":"n1","nodeKind":"code_location","text":"`+location+`"}]}`),
	}}
	view, err := Search(t.Context(), f.client(), "payments")
	require.NoError(t, err)
	require.Contains(t, view.Text, location)
	require.Contains(t, string(view.Data), location)
}
