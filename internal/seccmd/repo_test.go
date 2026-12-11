package seccmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

func TestMonitoredRepositoryPagination(t *testing.T) {
	const match = `[{"owner":"acme","repository":"orders","isEnrolled":true}]`
	const nonmatch = `[{"owner":"other","repository":"orders","isEnrolled":true}]`

	tests := []struct {
		name      string
		pages     []string
		wantCalls int
		wantMatch bool
		wantError bool
	}{
		{name: "empty page with a continuation", pages: []string{`[]`, match}, wantCalls: 2, wantMatch: true},
		{name: "final page at the limit", pages: []string{match}, wantCalls: maxRepositoryPages, wantMatch: true},
		{name: "pages remain without a match", wantCalls: maxRepositoryPages, wantError: true},
		{name: "pages remain after a match", pages: []string{match}, wantCalls: maxRepositoryPages, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				page := int(calls.Add(1))
				query := r.URL.Query()
				previous := ""
				if page > 1 {
					previous = strconv.Itoa(page - 1)
				}
				if query.Get("nextToken") != previous || query.Get("search") != "orders" {
					t.Errorf("page %d got unexpected query %s", page, query.Encode())
				}
				rows := nonmatch
				if page <= len(tt.pages) {
					rows = tt.pages[page-1]
				}
				next := strconv.Itoa(page)
				if page == tt.wantCalls && !tt.wantError {
					next = ""
				}
				_, _ = fmt.Fprintf(w, `{"repositories":%s,"nextToken":%q}`, rows, next)
			}))
			defer server.Close()
			client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}

			_, monitored, err := monitoredRepository(t.Context(), client, "acme/orders")
			if tt.wantError {
				require.ErrorContains(t, err, "repository lookup is incomplete")
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.wantMatch, monitored)
			require.Equal(t, tt.wantCalls, int(calls.Load()))
		})
	}
}
