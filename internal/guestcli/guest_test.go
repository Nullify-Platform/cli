package guestcli

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/gatewayclient"
)

func TestGatewayAddressOfTheEnvironment(t *testing.T) {
	const good = "http://127.0.0.1:7777"
	tests := []struct {
		name    string
		env     map[string]string
		mcp     string
		session map[string]string
		want    error
	}{
		{name: "a guest", env: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: good}, mcp: good + "/mcp",
			session: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: good}},
		{name: "a guest on IPv6 loopback", env: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: "http://[::1]:7777"}, mcp: "http://[::1]:7777/mcp",
			session: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: "http://[::1]:7777"}},
		{name: "a guest with no gateway", env: map[string]string{EnvGatewayMode: ModeRelay}, want: ErrNoSession},
		{name: "not a guest", env: map[string]string{EnvGatewayURL: good}, want: ErrNoSession},
		{name: "another host", env: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: "http://gateway.example:80"}, want: gatewayclient.ErrNonLoopbackURL},
		{name: "a host that starts like loopback", env: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: "http://127.0.0.1.example"}, want: gatewayclient.ErrNonLoopbackURL},
		{name: "https", env: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: "https://127.0.0.1:7777"}, want: gatewayclient.ErrNonLoopbackURL},
		{name: "a user in the address", env: map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: "http://user@127.0.0.1:7777"}, want: gatewayclient.ErrNonLoopbackURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(name string) string { return tt.env[name] }

			mcp, err := MCPURL(getenv)

			require.ErrorIs(t, err, tt.want)
			require.Equal(t, tt.mcp, mcp)
			require.Equal(t, tt.session, SessionEnv(getenv))
		})
	}
}
