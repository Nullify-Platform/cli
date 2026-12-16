package operator

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
)

func TestManagedPullValues(t *testing.T) {
	f := newReleaseFixture(t)
	f.cacheRelease(t, "1.0.0")
	const tokenService = "https://distribution.example.com"
	enabled := map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{
		"enabled": true, "tokenServiceURL": tokenService,
	}}}}

	for _, tt := range []struct {
		name         string
		registry     string
		pullSecret   string
		files        map[string]any
		ownChart     bool
		connectivity string
		want         map[string]any
	}{
		{name: "the released chart pulls from the Nullify registry", registry: "registry.example.com", want: enabled},
		{name: "a values file turns them off", registry: "registry.example.com",
			files: map[string]any{"advanced": map[string]any{"images": map[string]any{"pullCredentials": map[string]any{"enabled": false}}}}},
		{name: "a mirror", registry: "mirror.example.com/nullify"},
		{name: "a pull Secret of the values", registry: "registry.example.com", pullSecret: "nullify-registry-own"},
		{name: "the chart of --chart", registry: "registry.example.com", ownChart: true},
		{name: "an air-gapped licence", registry: "registry.example.com", connectivity: profile.Airgapped},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &settings{opts: f.options(), signedChart: !tt.ownChart}
			s.g.distURL = tokenService
			values := &chartValues{chartVersion: "1.0.0"}
			values.Advanced.Images.Registry = tt.registry
			if tt.pullSecret != "" {
				values.Advanced.Images.PullSecrets = append(values.Advanced.Images.PullSecrets, struct {
					Name string `json:"name"`
				}{Name: tt.pullSecret})
			}

			got, err := s.managedPullValues(LicenseClaims{Connectivity: tt.connectivity}, values, tt.files)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}
