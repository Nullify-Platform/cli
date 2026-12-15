package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestAutoUpdateApplies(t *testing.T) {
	tests := []struct {
		name         string
		command      string
		releaseBuild bool
		interactive  bool
		env          map[string]string
		want         bool
	}{
		{name: "release build running a command in a terminal", command: "findings", releaseBuild: true, interactive: true, want: true},
		{name: "release build opening the chat", command: "", releaseBuild: true, interactive: true, want: true},
		{name: "CI=false is not CI", command: "findings", releaseBuild: true, interactive: true, env: map[string]string{"CI": "false"}, want: true},
		{name: "no terminal, as in a script, build agent or editor MCP server", command: "mcp", releaseBuild: true, interactive: false, want: false},
		{name: "development build", command: "findings", releaseBuild: false, interactive: true, want: false},
		{name: "turned off", command: "findings", releaseBuild: true, interactive: true, env: map[string]string{selfupdate.DisableEnv: "1"}, want: false},
		{name: "empty opt-out variable", command: "findings", releaseBuild: true, interactive: true, env: map[string]string{selfupdate.DisableEnv: ""}, want: false},
		{name: "CI", command: "findings", releaseBuild: true, interactive: true, env: map[string]string{"CI": "true"}, want: false},
		{name: "cluster operations stay offline", command: "selfhosted", releaseBuild: true, interactive: true, want: false},
		{name: "update itself", command: "update", releaseBuild: true, interactive: true, want: false},
		{name: "version", command: "version", releaseBuild: true, interactive: true, want: false},
		{name: "shell completion request", command: cobra.ShellCompRequestCmd, releaseBuild: true, interactive: true, want: false},
		{name: "completion script", command: "completion", releaseBuild: true, interactive: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookupEnv := func(key string) (string, bool) {
				value, ok := tt.env[key]
				return value, ok
			}
			require.Equal(t, tt.want, autoUpdateApplies(tt.command, tt.releaseBuild, tt.interactive, lookupEnv))
		})
	}
}

func TestClaimAutoUpdate(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-time.Hour)

	tests := []struct {
		name      string
		stateFile string
		file      string
		quiet     bool
		wantStart bool
		wantOut   string
		wantState selfupdate.State
	}{
		{
			name:      "first run, with no state file, starts an update",
			stateFile: "unrelated.json",
			wantStart: true,
			wantState: selfupdate.State{CheckedAt: now},
		},
		{
			name:      "unreadable state starts over",
			stateFile: "update.json",
			file:      `{`,
			wantStart: true,
			wantState: selfupdate.State{CheckedAt: now},
		},
		{
			name:      "recent check does nothing",
			stateFile: "update.json",
			file:      `{"checked_at":"2026-12-10T11:00:00Z","notice_key":"updated:v1.3.0"}`,
			wantState: selfupdate.State{CheckedAt: recent, NoticeKey: "updated:v1.3.0"},
		},
		{
			name:      "notice prints once",
			stateFile: "update.json",
			file:      `{"checked_at":"2026-12-10T11:00:00Z","notice":"Nullify CLI updated from 1.2.3 to 1.3.0.","notice_key":"updated:v1.3.0"}`,
			wantOut:   "Nullify CLI updated from 1.2.3 to 1.3.0.\n",
			wantState: selfupdate.State{CheckedAt: recent, NoticeKey: "updated:v1.3.0"},
		},
		{
			name:      "quiet keeps the notice for later",
			stateFile: "update.json",
			file:      `{"checked_at":"2026-12-10T06:00:00Z","notice":"Nullify CLI updated from 1.2.3 to 1.3.0.","notice_key":"updated:v1.3.0"}`,
			quiet:     true,
			wantStart: true,
			wantState: selfupdate.State{CheckedAt: now, Notice: "Nullify CLI updated from 1.2.3 to 1.3.0.", NoticeKey: "updated:v1.3.0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", tt.stateFile), []byte(tt.file), 0o600))

			var out bytes.Buffer
			start, err := claimAutoUpdate(&out, now, tt.quiet)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantStart, start)
			require.Equal(t, tt.wantOut, out.String())

			store, err := selfupdate.DefaultStore()
			require.NoError(t, err)
			got, err := store.Load()
			require.NoError(t, err)
			require.True(t, tt.wantState.CheckedAt.Equal(got.CheckedAt), "checked_at %s, want %s", got.CheckedAt, tt.wantState.CheckedAt)
			got.CheckedAt = tt.wantState.CheckedAt
			require.Equal(t, tt.wantState, got)
		})
	}
}

func TestRecordNotice(t *testing.T) {
	tests := []struct {
		name   string
		state  selfupdate.State
		key    string
		notice string
		want   selfupdate.State
	}{
		{
			name: "new outcome is told", key: "check-failed", notice: "could not check",
			want: selfupdate.State{Notice: "could not check", NoticeKey: "check-failed"},
		},
		{
			name: "same outcome is not told again", state: selfupdate.State{NoticeKey: "check-failed"}, key: "check-failed", notice: "could not check",
			want: selfupdate.State{NoticeKey: "check-failed"},
		},
		{
			name: "cannot install a newer release is told again", state: selfupdate.State{NoticeKey: "cannot-install:v1.3.0"}, key: "cannot-install:v1.4.0", notice: "1.4.0 is available",
			want: selfupdate.State{Notice: "1.4.0 is available", NoticeKey: "cannot-install:v1.4.0"},
		},
		{
			name: "a good check lets the next failure be told", state: selfupdate.State{NoticeKey: "check-failed"},
			want: selfupdate.State{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, recordNotice(tt.state, tt.key, tt.notice))
		})
	}
}

func TestTopLevelName(t *testing.T) {
	root := &cobra.Command{Use: "nullify"}
	api := &cobra.Command{Use: "api"}
	admin := &cobra.Command{Use: "admin"}
	root.AddCommand(api)
	api.AddCommand(admin)

	tests := []struct {
		name string
		cmd  *cobra.Command
		want string
	}{
		{name: "root", cmd: root, want: ""},
		{name: "top-level command", cmd: api, want: "api"},
		{name: "subcommand", cmd: admin, want: "api"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, topLevelName(tt.cmd))
		})
	}
}

func TestUpgradeApplies(t *testing.T) {
	tests := []struct {
		current, latestTag string
		want               bool
	}{
		{current: "1.2.3", latestTag: "v1.3.0", want: true},
		{current: "1.3.0-rc.1", latestTag: "v1.3.0", want: true},
		{current: "1.3.0", latestTag: "v1.3.0", want: false},
		{current: "1.10.0", latestTag: "v1.9.0", want: false},
		{current: "dev", latestTag: "v1.3.0", want: false},
		{current: "1.2.3", latestTag: "nightly", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.current+" to "+tt.latestTag, func(t *testing.T) {
			require.Equal(t, tt.want, upgradeApplies(tt.current, tt.latestTag))
		})
	}
}

func TestBackgroundEnv(t *testing.T) {
	wd, err := os.Getwd()
	require.NoError(t, err)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	other := filepath.Join(t.TempDir(), "other.pem")

	tests := []struct {
		name       string
		flagBundle string
		envBundle  string
		want       []string
	}{
		{name: "no CA bundle"},
		{name: "flag wins", flagBundle: bundle, envBundle: other, want: []string{"NULLIFY_CA_BUNDLE=" + bundle}},
		{name: "environment", envBundle: bundle, want: []string{"NULLIFY_CA_BUNDLE=" + bundle}},
		{name: "relative path made absolute", envBundle: filepath.Join("certs", "ca.pem"), want: []string{"NULLIFY_CA_BUNDLE=" + filepath.Join(wd, "certs", "ca.pem")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, err := backgroundEnv(tt.flagBundle, tt.envBundle)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, env)
		})
	}
}
