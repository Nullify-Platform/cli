package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckTokenExpiry(t *testing.T) {
	const token = "GitHub-42\tservice account token t1 of ci expires at 2026-12-18 09:00 UTC\n"
	tests := []struct {
		name, exists, tokens string
		exit                 int
		status, detail       string
	}{
		{name: "an older release has no table", exists: "f\n"},
		{name: "no token expires", exists: "t\n", tokens: "\n", status: statusPass, detail: "no API token expires"},
		{name: "a token expires", exists: "t\n", tokens: token, status: statusWarn, detail: "tokens that expire within 7 days (1): Acme: service account token t1 of ci"},
		{name: "tokens of two organizations", exists: "t\n", tokens: token + "GitLab-7\tpersonal token t2 of dev expires at 2026-12-19 09:00 UTC\n", status: statusWarn, detail: "UTC; GitLab-7: personal token t2 of dev"},
		{name: "a long list is cut", exists: "t\n", tokens: strings.Repeat(token, 7), status: statusWarn, detail: "; 2 more"},
		{name: "a failed query is not a pass", exit: 1, status: statusWarn, detail: "not checked: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*exec*psql*", out: tt.exists, next: tt.tokens, exit: tt.exit}})
			k := testKube()
			r := &report{out: new(strings.Builder)}

			checkTokenExpiry(t.Context(), &toolbox{k: k, pod: "box"}, []installTenant{{id: "GitHub-42", name: "Acme"}, {id: "GitLab-7", name: "GitLab-7"}}, r)

			require.Contains(t, loggedCalls(t, calls)[0], "tenants=GitHub-42,GitLab-7")

			if tt.status == "" {
				require.Empty(t, r.results)
				require.Len(t, loggedCalls(t, calls), 1)
				return
			}
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.detail)
		})
	}
}
