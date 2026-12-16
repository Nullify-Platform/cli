package release

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNewerReleaseFilesAskForANewerCLI checks that an index.json or
// release.json of a newer schema, or one that does not decode, asks for a
// newer CLI and not for a field that this CLI does not know.
func TestNewerReleaseFilesAskForANewerCLI(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "newer schema with a field of another type", raw: `{"schemaVersion":9,"releases":{"1.0.0":{}}}`, want: "schemaVersion 9, and this CLI reads up to"},
		{name: "schemaVersion that is not a number", raw: `{"schemaVersion":"2027-01"}`, want: `schemaVersion "2027-01"`},
		{name: "known schema that does not decode", raw: `{"schemaVersion":1,"releases":"all","version":3}`, want: "does not decode"},
		{name: "not JSON", raw: `<html>`, want: "does not decode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, indexErr := ParseIndex([]byte(tt.raw))
			_, manifestErr := ParseManifest([]byte(tt.raw))

			for _, err := range []error{indexErr, manifestErr} {
				require.ErrorIs(t, err, ErrUnsupportedSchema)
				require.ErrorContains(t, err, tt.want)
				require.ErrorContains(t, err, "update the CLI to read this release")
			}
		})
	}
}
