package wizard

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/stretchr/testify/require"
)

func TestRunSkipsCompletedSteps(t *testing.T) {
	executedSteps := []string{}

	steps := []Step{
		{
			Name:  "already done",
			Check: func(ctx context.Context) bool { return true },
			Execute: func(ctx context.Context) error {
				executedSteps = append(executedSteps, "already done")
				return nil
			},
		},
		{
			Name:  "needs work",
			Check: func(ctx context.Context) bool { return false },
			Execute: func(ctx context.Context) error {
				executedSteps = append(executedSteps, "needs work")
				return nil
			},
		},
	}

	err := Run(context.Background(), steps)
	require.NoError(t, err)
	require.Equal(t, []string{"needs work"}, executedSteps)
}

func TestRunNilCheckAlwaysExecutes(t *testing.T) {
	executed := false

	steps := []Step{
		{
			Name:  "no check",
			Check: nil,
			Execute: func(ctx context.Context) error {
				executed = true
				return nil
			},
		},
	}

	err := Run(context.Background(), steps)
	require.NoError(t, err)
	require.True(t, executed)
}

func TestRunStopsOnError(t *testing.T) {
	executedSteps := []string{}

	steps := []Step{
		{
			Name: "fails",
			Execute: func(ctx context.Context) error {
				executedSteps = append(executedSteps, "fails")
				return context.Canceled
			},
		},
		{
			Name: "should not run",
			Execute: func(ctx context.Context) error {
				executedSteps = append(executedSteps, "should not run")
				return nil
			},
		},
	}

	err := Run(context.Background(), steps)
	require.Error(t, err)
	require.Equal(t, []string{"fails"}, executedSteps)
}

func TestDomainFromInput(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", "nullify.ai"},
		{"  \n", "nullify.ai"},
		{"acme\n", "acme.nullify.ai"},
		{"https://app.acme.nullify.ai/findings", "acme.nullify.ai"},
		{"https://app.router.dev.nullify.ai", "router.dev.nullify.ai"},
		{"https://nullify.example.com/api", "nullify.example.com/api"},
		{"https://api.example.com", "api.example.com/"},
		{"https://example.com:8443/tools/api/", "example.com:8443/tools/api"},
		{"app.nullify.ai", "nullify.ai"},
		{"https://api.nullify.ai", "nullify.ai"},
	}
	for _, tt := range tests {
		got, err := domainFromInput(tt.input)
		require.NoError(t, err)
		require.Equal(t, tt.want, got, tt.input)
	}
}

func TestAuthStepCheckRequiresUsableSession(t *testing.T) {
	tests := []struct {
		name       string
		configHost string
		creds      map[string]auth.HostCredentials
		want       bool
	}{
		{
			name:       "tenant with token",
			configHost: "api.acme.nullify.ai",
			creds:      map[string]auth.HostCredentials{"acme.nullify.ai": {AccessToken: "t"}},
			want:       true,
		},
		{
			name:       "router with selected installation",
			configHost: "api.nullify.ai",
			creds:      map[string]auth.HostCredentials{"nullify.ai": {AccessToken: "t", DataHost: "acme.nullify.ai"}},
			want:       true,
		},
		{
			name:       "router without installation",
			configHost: "nullify.ai",
			creds:      map[string]auth.HostCredentials{"nullify.ai": {AccessToken: "t"}},
			want:       false,
		},
		{
			name:       "no credentials",
			configHost: "nullify.ai",
			want:       false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			require.NoError(t, auth.SaveConfig(&auth.Config{Host: tt.configHost}))
			for h, c := range tt.creds {
				require.NoError(t, auth.SaveHostCredentials(h, c))
			}

			target, err := domainFromInput(tt.configHost)
			require.NoError(t, err)
			require.Equal(t, tt.want, AuthStep(&target, auth.InstallationPicker{}, auth.LoginOptions{}).Check(context.Background()))
		})
	}
}

func TestAuthStepChecksManagedHostWithoutSavingIt(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	target := "acme.nullify.ai"
	step := AuthStep(&target, auth.InstallationPicker{}, auth.LoginOptions{PreserveHost: true})
	require.False(t, step.Check(t.Context()))
	require.NoError(t, auth.SaveHostCredentials(target, auth.HostCredentials{AccessToken: "t"}))
	require.True(t, step.Check(t.Context()))
	_, err := auth.LoadConfig()
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestSetupReusesOneInputStream(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	input := auth.NewLoginInput(strings.NewReader("https://cluster.example.com/api\ny\nn\n"))
	var target string
	require.NoError(t, DomainStep(&target, input).Execute(t.Context()))
	require.Equal(t, "cluster.example.com/api", target)
	_, err := auth.LoadConfig()
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Same(t, input, auth.NewLoginInput(input))
	require.True(t, confirmOnTerminal(input, "First"))
	require.False(t, confirmOnTerminal(input, "Second"))
	require.False(t, confirmOnTerminal(nil, "No terminal"))
}

func TestSetupHonorsExplicitTarget(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	require.NoError(t, auth.SaveConfig(&auth.Config{Host: "acme.nullify.ai"}))
	require.NoError(t, auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{AccessToken: "t"}))
	target := "cluster.example.com/api"
	require.NoError(t, DomainStep(&target, nil).Execute(t.Context()))
	require.Equal(t, "cluster.example.com/api", target)
	require.False(t, AuthStep(&target, auth.InstallationPicker{}, auth.LoginOptions{}).Check(t.Context()))
	cfg, err := auth.LoadConfig()
	require.NoError(t, err)
	require.Equal(t, "acme.nullify.ai", cfg.Host)
}
