package pkgpolicy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNearestVersions(t *testing.T) {
	tests := []struct {
		name       string
		from       string
		candidates []string
		want       []string
	}{
		{name: "same minor, then same major, then other major", from: "4.17.20", candidates: []string{"3.10.1", "5.0.0", "4.16.6", "4.17.21"}, want: []string{"4.17.21", "4.16.6", "5.0.0", "3.10.1"}},
		{name: "the newer of two that are equally near", from: "2.5.0", candidates: []string{"2.4.0", "2.6.0"}, want: []string{"2.6.0", "2.4.0"}},
		{name: "not itself, not twice, not text", from: "1.0.0", candidates: []string{"1.0.0", "1.0.1", "1.0.1", "latest", ""}, want: []string{"1.0.1"}},
		{name: "no pre-release of a release", from: "1.0.0", candidates: []string{"1.1.0-beta.1", "1.2.0"}, want: []string{"1.2.0"}},
		{name: "a pre-release of a pre-release", from: "1.1.0-beta.2", candidates: []string{"1.1.0-beta.1", "1.2.0"}, want: []string{"1.1.0-beta.1", "1.2.0"}},
		{name: "Go versions keep their v", from: "v1.9.0", candidates: []string{"v1.8.4", "v1.10.0"}, want: []string{"v1.10.0", "v1.8.4"}},
		{name: "no version starts at the newest", from: "", candidates: []string{"1.0.0", "2.0.0"}, want: []string{"2.0.0", "1.0.0"}},
		{name: "no candidates", from: "1.0.0", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, NearestVersions(tt.from, tt.candidates))
		})
	}
}
