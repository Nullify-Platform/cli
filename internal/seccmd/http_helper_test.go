package seccmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

type authorizationRecorder map[string]string

func (r authorizationRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r[req.URL.String()] = req.Header.Get("Authorization")
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
}

func TestDoAPIGetSendsTheTokenToTheInstall(t *testing.T) {
	for host, want := range map[string]string{
		"acme.nullify.ai":               "https://api.acme.nullify.ai/admin/x",
		"nullify.example.com/api":       "https://nullify.example.com/api/admin/x",
		"install.acme.nullify.ai/api":   "https://install.acme.nullify.ai/api/admin/x",
		"api.nullify.example.com/":      "https://api.nullify.example.com/admin/x",
		"tools.example.com/nullify/api": "https://tools.example.com/nullify/api/admin/x",
	} {
		t.Run(host, func(t *testing.T) {
			seen := authorizationRecorder{}
			c := api.NewClient(host, "secret", nil, api.WithHTTPClient(&http.Client{Transport: seen}))

			_, err := doAPIGet(t.Context(), c, "/admin/x", nil)

			require.ErrorIs(t, err, nil)
			require.Equal(t, authorizationRecorder{want: "Bearer secret"}, seen)
		})
	}
}
