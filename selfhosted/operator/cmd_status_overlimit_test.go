package operator

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStatusSaysWhenACountIsOverTheLimit checks the status text after a
// renewal that lowers a limit below the count of the install: the install
// keeps the seats and repositories it has, and the operator needs to know.
func TestStatusSaysWhenACountIsOverTheLimit(t *testing.T) {
	count := func(v float64) *float64 { return &v }
	state := &InstallState{Limits: []InstallLimit{
		{Name: "seats", Limit: 50, Used: count(12)},
		{Name: "repositories", Limit: 100, Used: count(140)},
		{Name: "tenants", Limit: 0, Used: count(3)},
	}}
	var out bytes.Buffer

	require.NoError(t, printInstallState(&out, state))

	text := out.String()
	require.Contains(t, text, "Limit:        seats 12 of 50\n")
	require.Contains(t, text, "Limit:        repositories 140 of 100: OVER THE LIMIT. The enrolled repositories stay enrolled")
	require.Contains(t, text, "Limit:        tenants 3 of no limit\n")
}
