package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestAutoUpdateApplies(t *testing.T) {
	tests := []struct {
		name         string
		command      string
		releaseBuild bool
		env          map[string]string
		want         bool
	}{
		{name: "release build running a command", command: "findings", releaseBuild: true, want: true},
		{name: "release build opening the chat", command: "", releaseBuild: true, want: true},
		{name: "development build", command: "findings", releaseBuild: false, want: false},
		{name: "turned off", command: "findings", releaseBuild: true, env: map[string]string{selfupdate.DisableEnv: "1"}, want: false},
		{name: "CI", command: "findings", releaseBuild: true, env: map[string]string{"CI": "true"}, want: false},
		{name: "update itself", command: "update", releaseBuild: true, want: false},
		{name: "version", command: "version", releaseBuild: true, want: false},
		{name: "shell completion request", command: cobra.ShellCompRequestCmd, releaseBuild: true, want: false},
		{name: "completion script", command: "completion", releaseBuild: true, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(key string) string { return tt.env[key] }
			require.Equal(t, tt.want, autoUpdateApplies(tt.command, tt.releaseBuild, getenv))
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

func TestBackgroundUpdateNoticeWithoutAnUpgrade(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		body     string
		contains string
	}{
		{name: "latest version", status: http.StatusOK, body: `{"tag_name":"v1.3.0"}`, contains: ""},
		{name: "newer than the latest release", status: http.StatusOK, body: `{"tag_name":"v1.2.0"}`, contains: ""},
		{name: "release check fails", status: http.StatusForbidden, body: `{}`, contains: "could not check for updates: download "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(srv.Close)
			source := selfupdate.Source{HTTP: srv.Client(), LatestURL: srv.URL, DownloadURL: srv.URL}

			notice := backgroundUpdateNotice(context.Background(), source, "1.3.0", "linux", "amd64")
			require.Contains(t, notice, tt.contains)
			require.Equal(t, tt.contains == "", notice == "")
		})
	}
}
