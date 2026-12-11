package apierror

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHandleErrorNamesTheMissingPermission(t *testing.T) {
	denied := `{"status":"PERMISSION_DENIED","error":"insufficient permissions"}`
	tests := []struct {
		name   string
		status int
		method string
		path   string
		body   string
		want   string
	}{
		{
			name: "allowlist needs finding write", status: http.StatusForbidden, method: http.MethodPost,
			path: "/sast/findings/01M8WXGS82B2EJ1585M6DY9Y76/allowlist", body: denied,
			want: "You need the finding:write permission (role editor or admin) to allowlist findings. Ask an organisation admin. An API token also needs the permission in its scopes. (API error 403 on POST /sast/findings/01M8WXGS82B2EJ1585M6DY9Y76/allowlist: insufficient permissions)",
		},
		{
			name: "dependency ticket needs finding write", status: http.StatusForbidden, method: http.MethodPost,
			path: "/sca/dependencies/findings/abc/ticket", body: denied,
			want: "You need the finding:write permission (role editor or admin) to create tickets for findings. Ask an organisation admin. An API token also needs the permission in its scopes. (API error 403 on POST /sca/dependencies/findings/abc/ticket: insufficient permissions)",
		},
		{
			name: "ledger needs config read", status: http.StatusForbidden, method: http.MethodGet,
			path: "/admin/metrics/usage/ledger", body: denied,
			want: "You need the config:read permission (role viewer, editor or admin) to read usage and cost. Ask an organisation admin. An API token also needs the permission in its scopes. (API error 403 on GET /admin/metrics/usage/ledger: insufficient permissions)",
		},
		{
			name: "vulnerability findings need finding list", status: http.StatusForbidden, method: http.MethodGet,
			path: "/sca/vulnerabilities/CVE-2025-22869/findings", body: denied,
			want: "You need the finding:list permission (role viewer, editor or admin) to look up vulnerabilities. Ask an organisation admin. An API token also needs the permission in its scopes. (API error 403 on GET /sca/vulnerabilities/CVE-2025-22869/findings: insufficient permissions)",
		},
		{
			name: "unknown route names the route", status: http.StatusForbidden, method: http.MethodDelete,
			path: "/admin/users/u1", body: denied,
			want: "Your role does not allow DELETE /admin/users/u1. Ask an organisation admin. (API error 403 on DELETE /admin/users/u1: insufficient permissions)",
		},
		{
			name: "other forbidden reason keeps the server text", status: http.StatusForbidden, method: http.MethodPost,
			path: "/sast/findings/abc/allowlist", body: `{"error":"managed account denied"}`,
			want: "API error 403 on /sast/findings/abc/allowlist: managed account denied",
		},
		{
			name: "gateway forbidden is not a permission denial", status: http.StatusForbidden, method: http.MethodPost,
			path: "/sast/findings/abc/allowlist", body: `{"message":"Forbidden"}`,
			want: `API error 403 on /sast/findings/abc/allowlist: {"message":"Forbidden"}`,
		},
		{
			name: "not found is unchanged", status: http.StatusNotFound, method: http.MethodGet,
			path: "/sast/findings/abc", body: `{"error":"insufficient permissions"}`,
			want: "API error 404 on /sast/findings/abc: insufficient permissions",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tt.status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
				Request:    &http.Request{Method: tt.method, URL: &url.URL{Path: tt.path}},
			}

			require.EqualError(t, HandleError(resp), tt.want)
		})
	}
}
