package mcpremote

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func staticClient(t *testing.T, f *fakeHosted, prompt *bytes.Buffer) (*Client, Store) {
	store := tempStore(t)
	client := f.client(t, store, prompt)
	client.StaticToken = "test-static-token"
	client.OpenBrowser = func(string) error {
		t.Error("the relay opened a browser with a static token")
		return errors.New("no browser")
	}
	return client, store
}

func TestRelaySendsOnlyTheStaticToken(t *testing.T) {
	f := newFakeHosted(t)
	f.live = "test-static-token"
	var prompt bytes.Buffer
	client, store := staticClient(t, f, &prompt)

	s := startRelay(t, client)
	s.call(initializeMsg)
	tools := s.call(listMsg)
	require.Len(t, tools["result"].(map[string]any)["tools"], 2)
	s.stop()

	f.mu.Lock()
	defer f.mu.Unlock()
	require.Len(t, f.mcpCalls, 2)
	for _, h := range f.mcpCalls {
		require.Equal(t, "Bearer test-static-token", h.Get("Authorization"))
	}
	require.Empty(t, f.registrations)
	require.Empty(t, f.authorizes)
	require.Empty(t, f.tokenForms)
	require.Empty(t, prompt.String())
	_, err := os.Stat(store.Path)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestRelayStaticTokenRefusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *fakeHosted)
		want  string
	}{
		{name: "token refused", setup: func(f *fakeHosted) { f.live = "test-other-token" }, want: "refused the token in NULLIFY_MCP_TOKEN (HTTP 401)"},
		{name: "access denied", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusForbidden }, want: "denied access (HTTP 403)"},
		{name: "redirect not followed", setup: func(f *fakeHosted) { f.mcpStatus = http.StatusFound }, want: "does not follow redirects"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeHosted(t)
			f.live = "test-static-token"
			tt.setup(f)
			var prompt bytes.Buffer
			client, store := staticClient(t, f, &prompt)

			s := startRelay(t, client)
			msg := errorMessage(t, s.call(listMsg))
			s.stop()

			require.Contains(t, msg, tt.want)
			require.NotContains(t, msg, "test-static-token")
			f.mu.Lock()
			defer f.mu.Unlock()
			require.Zero(t, f.redirectHits)
			require.Empty(t, f.registrations)
			require.Empty(t, f.tokenForms)
			require.Empty(t, prompt.String())
			_, err := os.Stat(store.Path)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
