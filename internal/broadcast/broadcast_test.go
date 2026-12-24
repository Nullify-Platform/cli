package broadcast

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"
)

func TestURL(t *testing.T) {
	tests := []struct {
		name, host, tenant, want string
	}{
		{name: "dedicated instance", host: "acme.nullify.ai", tenant: "GitHub-42", want: "wss://api.acme.nullify.ai/broadcast?tenantId=GitHub-42"},
		{name: "self-hosted install", host: "nullify.example.com:8443/nullify/api", tenant: "GitLab-42", want: "wss://nullify.example.com:8443/nullify/api/broadcast?tenantId=GitLab-42"},
		{name: "a tenant with reserved characters", host: "acme.nullify.ai", tenant: "Bitbucket-a&b", want: "wss://api.acme.nullify.ai/broadcast?tenantId=Bitbucket-a%26b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, URL(tt.host, tt.tenant))
		})
	}
}

func TestOrigin(t *testing.T) {
	tests := []struct {
		name, host, want string
	}{
		{name: "dedicated instance", host: "acme.nullify.ai", want: "https://app.nullify.ai"},
		{name: "self-hosted install", host: "nullify.example.com:8443/api", want: "https://nullify.example.com:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Origin(tt.host))
		})
	}
}

type tokens struct{ refreshErr error }

func (tokens) Token(context.Context) (string, error) { return "secret-old", nil }

func (s tokens) Refresh(context.Context) (string, error) { return "secret-new", s.refreshErr }

func TestDial(t *testing.T) {
	errRefresh := errors.New("no login")
	tests := []struct {
		name        string
		accepts     string
		tokens      tokens
		wantCookies []string
		wantErr     error
	}{
		{name: "the stored token is accepted", accepts: "secret-old", wantCookies: []string{"access_token=secret-old"}},
		{name: "a refused token is refreshed once", accepts: "secret-new", wantCookies: []string{"access_token=secret-old", "access_token=secret-new"}},
		{name: "the new token is refused too", accepts: "other", wantCookies: []string{"access_token=secret-old", "access_token=secret-new"}, wantErr: ErrRefused},
		{name: "the refresh fails", accepts: "secret-new", tokens: tokens{refreshErr: errRefresh}, wantCookies: []string{"access_token=secret-old"}, wantErr: errRefresh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cookies, headers []string
			mux := map[bool]http.HandlerFunc{
				false: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
				true: func(w http.ResponseWriter, r *http.Request) {
					conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"app.nullify.ai"}})
					require.NoError(t, err)
					_, _, _ = conn.Read(r.Context())
				},
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				cookies = append(cookies, r.Header.Get("Cookie"))
				headers = append(headers, r.Header.Get("Authorization"))
				mux[r.Header.Get("Cookie") == "access_token="+tt.accepts](w, r)
			}))
			defer server.Close()

			dialer := Dialer{URL: "ws" + strings.TrimPrefix(server.URL, "http"), Origin: DefaultOrigin, Tokens: tt.tokens, HTTPClient: server.Client()}
			conn, err := dialer.Dial(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantErr == nil, conn != nil)
			require.NotContains(t, errors.Join(err, errors.New("")).Error(), "secret")
			require.Equal(t, tt.wantCookies, cookies)
			require.Equal(t, make([]string, len(cookies)), headers)
		})
	}
}
