package cdp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDevToolsProbeStaysOnTheSessionPort(t *testing.T) {
	version := `{"webSocketDebuggerUrl":"ws://127.0.0.1:1/devtools/browser/abc"}`
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, version) }))
	defer elsewhere.Close()
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		wantPath string
		wantOK   bool
	}{
		{name: "a browser on the port", handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, version) }, wantPath: "/devtools/browser/abc", wantOK: true},
		{name: "a port that redirects to another host", handler: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/json/version", http.StatusFound)
		}, wantPath: "", wantOK: false},
		{name: "a reply that names a page, not the browser", handler: func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"webSocketDebuggerUrl":"ws://127.0.0.1:1/devtools/page/abc"}`)
		}, wantPath: "", wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			port, err := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
			require.NoError(t, err)

			path, ok := endpoint(context.Background(), port)

			require.Equal(t, tc.wantPath, path)
			require.Equal(t, tc.wantOK, ok)
		})
	}
}
