package apiexclude

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReason(t *testing.T) {
	tests := []struct {
		name, method, path string
		want               string
		excluded           bool
	}{
		{name: "prefix", method: "GET", path: "/auth/logout", want: "auth handshake that the CLI drives through its sign-in", excluded: true},
		{name: "prefix covers every method", method: "DELETE", path: "/admin/operator/tenants/{id}", want: "staff only: OperatorAuth or StaffAuth", excluded: true},
		{name: "operation", method: "POST", path: "/secrets/findings/allowlist", want: "deprecated alias of POST /secrets/credentials/findings/allowlist", excluded: true},
		{name: "operation method is case insensitive", method: "post", path: "/secrets/findings/unallowlist", want: "deprecated alias of POST /secrets/credentials/findings/unallowlist", excluded: true},
		{name: "sibling method of an excluded operation", method: "GET", path: "/secrets/findings/allowlist"},
		{name: "replacement route", method: "POST", path: "/secrets/credentials/findings/allowlist"},
		{name: "prefix needs a path start", method: "GET", path: "/v1/auth/logout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Reason(tt.method, tt.path)
			require.Equal(t, tt.excluded, ok)
			require.Equal(t, tt.want, got)
		})
	}
}
