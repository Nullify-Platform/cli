package pkgpolicy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGatewayLauncherArguments(t *testing.T) {
	const host = "tenant.pkg.example"
	for _, tc := range []struct {
		eco            Ecosystem
		managers       []string
		needsUserFiles bool
	}{
		{EcosystemPyPI, []string{"", "pip", "pip3", "uv", "uvx", "pipx", "python", "pixi"}, false},
		{EcosystemConda, []string{"", "conda", "mamba", "micromamba"}, false},
		{EcosystemPyPI, []string{"pdm", "pipenv", "poetry"}, true},
		{EcosystemConda, []string{"pixi"}, true},
		{EcosystemNPM, []string{"npm"}, false},
	} {
		for _, manager := range tc.managers {
			want := []string{"gate", "--gateway", host, "--ecosystem", string(tc.eco)}
			if tc.needsUserFiles {
				want = append(want, "--manager", manager)
			}
			require.Equal(t, want, gateArgs(host, tc.eco, manager), manager)
		}
	}
}
