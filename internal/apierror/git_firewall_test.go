package apierror

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitFirewallUnavailableMessage(t *testing.T) {
	tests := []struct {
		name        string
		route       string
		status      int
		contentType string
		body        string
		want        string
	}{
		{"service router missing route", "/admin/git-firewall/policy?githubOwnerId=1", 404, "text/plain; charset=utf-8", "404 page not found\n", "the Developer firewall Git operation is unavailable on this server (API error 404 on /admin/git-firewall/policy)"},
		{"gateway missing route", "/admin/git-firewall/requests", 404, "application/json", `{"message":"Not Found"}`, "the Developer firewall Git operation is unavailable on this server (API error 404 on /admin/git-firewall/requests)"},
		{"missing request", "/admin/git-firewall/requests/r1/decision", 404, "application/json", `{"error":"request not found"}`, "API error 404 on /admin/git-firewall/requests/r1/decision: request not found"},
		{"forbidden", "/admin/git-firewall/policy", 403, "text/plain", "404 page not found", "API error 403 on /admin/git-firewall/policy: 404 page not found"},
		{"server failure", "/admin/git-firewall/policy", 500, "text/plain", "404 page not found", "API error 500 on /admin/git-firewall/policy: 404 page not found"},
		{"other admin route", "/admin/teams", 404, "text/plain", "404 page not found", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /admin/teams)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, _, _ := strings.Cut(tt.route, "?")
			resp := &http.Response{
				StatusCode: tt.status,
				Header:     http.Header{"Content-Type": []string{tt.contentType}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
				Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}},
			}
			require.EqualError(t, HandleErrorForRoute(resp, tt.route), tt.want)
		})
	}
}
