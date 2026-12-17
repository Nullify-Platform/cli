package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckTokenExpiry(t *testing.T) {
	const token = "service account token t1 of ci expires at 2026-12-18 09:00 UTC\n"
	tests := []struct {
		name, exists, tokens string
		exit                 int
		status, detail       string
	}{
		{name: "an older release has no table", exists: "f\n"},
		{name: "no token expires", exists: "t\n", tokens: "\n", status: statusPass, detail: "no API token expires"},
		{name: "a token expires", exists: "t\n", tokens: token, status: statusWarn, detail: "tokens that expire within 7 days (1): service account token t1 of ci"},
		{name: "a long list is cut", exists: "t\n", tokens: strings.Repeat(token, 7), status: statusWarn, detail: "; 2 more"},
		{name: "a failed query is not a pass", exit: 1, status: statusWarn, detail: "not checked: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*exec*psql*", out: tt.exists, next: tt.tokens, exit: tt.exit}})
			k := testKube()
			r := &report{out: new(strings.Builder)}

			checkTokenExpiry(t.Context(), &toolbox{k: k, pod: "box"}, "acme", r)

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
