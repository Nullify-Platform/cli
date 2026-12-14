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

func TestSearchBrowserCachesTabs(t *testing.T) {
	ctx := t.Context()
	f := &fakeAPI{routes: []route{
		ok("POST", "/context/memories/search", `{"results":[{"memory":{"id":"m1","content":"First"}},{"memory":{"id":"m2","content":"Second"}}]}`),
		{method: "GET", path: "/context/asset-graph/retrieve", status: 403, body: `{"error":"insufficient permissions"}`},
		ok("POST", "/admin/findings", noFindings),
		ok("POST", "/context/vault/search", `{"results":[{"documentId":"d1","fileName":"Runbook","startPage":3,"endPage":4,"startLine":12,"text":"Owner team"}]}`),
	}}
	v, err := f.service("", "").search(ctx, "payments")
	require.NoError(t, err)
	page := v.Work
	require.Len(t, page.Items, 3)
	require.Equal(t, "m1", page.Items[0].ID)
	require.Equal(t, "d1", page.Items[1].ID)
	require.Equal(t, "m2", page.Items[2].ID)
	require.Contains(t, page.Scope, "Permission denied")
	for _, name := range []string{"Memories", "Assets", "Findings", "Documents", "All"} {
		require.Equal(t, name, page.NextState)
		page, err = page.Load(ctx, 1, name)
		require.NoError(t, err)
		switch name {
		case "Assets":
			require.Empty(t, page.Items)
			require.Equal(t, "Permission denied", page.Empty)
		case "Findings":
			require.Empty(t, page.Items)
			require.Contains(t, page.Empty, "No matches")
		case "Documents":
			require.Len(t, page.Items, 1)
			text, err := page.Items[0].Open(ctx)
			require.NoError(t, err)
			require.Contains(t, text, "Pages 3–4 · Line 12")
			require.Contains(t, text, "Owner team")
		}
	}
	require.Len(t, f.calls, 4)
	_, err = page.Load(ctx, 1, page.State)
	require.NoError(t, err)
	require.Len(t, f.calls, 8)
}

func TestSearchIsolatesSources(t *testing.T) {
	ctx := t.Context()
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/ticketing/tickets", `{"tickets":[{"id":"T1","ticketIdentifier":"PAY-40","platform":"Jira","ticketTitle":"Fix checkout","ticketStatus":"Open","findingId":"F1","assigneeEmail":"private@example.org","syncError":"sensitive"}]}`),
		ok("POST", "/context/vault/search", `{"results":[]}`),
	}}
	s := f.service("", "")
	for _, bad := range []string{"--source bogus test", "--source= test", "--source documents x", "--source tickets https://test.invalid/?sig=abc", "--unknown test"} {
		_, err := s.search(ctx, bad)
		require.ErrorIs(t, err, ErrUsage)
	}
	require.Empty(t, f.calls)
	v, err := s.search(ctx, "--source=tickets checkout")
	require.NoError(t, err)
	require.Contains(t, v.Text, "PAY-40")
	require.Contains(t, v.Text, "Finding F1")
	require.NotContains(t, v.Text, "private")
	require.NotContains(t, v.Text, "sensitive")
	require.Empty(t, v.Work.NextState)
	docs, err := s.search(ctx, "--source documents checkout")
	require.NoError(t, err)
	require.Equal(t, "Search · Documents", docs.Work.Title)
	require.Equal(t, []string{"GET /admin/ticketing/tickets", "POST /context/vault/search"}, f.calls)
}
