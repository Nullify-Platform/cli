package managed

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "a Gemfury token in the path", raw: "https://npm.fury.io/3xYz9Qa7Lm2Nb8Kc4Rt1/acme/",
			want: "https://npm.fury.io/REDACTED/acme/"},
		{name: "a Gemfury token with fewer than 2 digits", raw: "https://npm.fury.io/AbCdEfGhIjKlMnOpQrSt/acct/",
			want: "https://npm.fury.io/REDACTED/acct/"},
		{name: "a Gemfury token with a port and no digits", raw: "https://pypi.fury.io:443/AbCdEfGhIjKlMnOpQr/acct/simple",
			want: "https://pypi.fury.io:443/REDACTED/acct/simple"},
		{name: "a known token prefix in the path", raw: "https://npm.example/npm_aB3dE5fG7hJ9kL1mN3pQ/registry/",
			want: "https://npm.example/REDACTED/registry/"},
		{name: "a fragment", raw: "https://pkgs.example/simple#token=s3cr3tvalue", want: "https://pkgs.example/simple#REDACTED"},
		{name: "a fragment after a query", raw: "https://pkgs.example/simple?a=b#x", want: "https://pkgs.example/simple?a=REDACTED#REDACTED"},
		{name: "a conda token path", raw: "https://conda.example/t/abc/main", want: "https://conda.example/t/REDACTED/main"},
		{name: "ordinary path segments stay readable",
			raw:  "https://gitlab.example/api/v4/projects/1234/packages/pypi/simple",
			want: "https://gitlab.example/api/v4/projects/1234/packages/pypi/simple"},
		{name: "a long feed name stays readable", raw: "https://acme.jfrog.io/artifactory/api/npm/npm-virtual-remote-production/",
			want: "https://acme.jfrog.io/artifactory/api/npm/npm-virtual-remote-production/"},
		{name: "a host named t is not a token path", raw: "https://t/simple", want: "https://t/simple"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, redactURL(tt.raw))
		})
	}
}
