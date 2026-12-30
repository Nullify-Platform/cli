package cmd

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// A build without ldflags, such as `go install`, still answers --version.
func TestRootVersionFlag(t *testing.T) {
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"--version"})

	require.NoError(t, rootCmd.Execute())
	require.Contains(t, out.String(), "nullify version ")
	require.NotContains(t, out.String(), "unknown flag")
}

func TestCapabilities(t *testing.T) {
	tests := []struct {
		name  string
		build func() *cobra.Command
		want  []string
	}{
		{name: "this build", build: func() *cobra.Command { return rootCmd }, want: []string{
			"chat.ide.v1", "doctor.managed", "doctor.managed.report",
			"hooks.stop.hook.antigravity", "hooks.stop.hook.claude-code", "hooks.stop.hook.codex", "hooks.stop.hook.copilot", "hooks.stop.hook.cursor", "hooks.stop.hook.devin", "hooks.stop.hook.gemini", "hooks.stop.hook.junie", "hooks.stop.hook.kiro", "hooks.stop.hook.opencode",
			"packages.check.hook.antigravity", "packages.check.hook.claude-code", "packages.check.hook.codex", "packages.check.hook.copilot", "packages.check.hook.cursor", "packages.check.hook.devin", "packages.check.hook.gemini", "packages.check.hook.junie", "packages.check.hook.kiro", "packages.check.hook.opencode",
			"packages.check.json.v1",
			"secrets.scan-file.hook.antigravity", "secrets.scan-file.hook.claude-code", "secrets.scan-file.hook.codex", "secrets.scan-file.hook.copilot", "secrets.scan-file.hook.cursor", "secrets.scan-file.hook.devin", "secrets.scan-file.hook.gemini", "secrets.scan-file.hook.junie", "secrets.scan-file.hook.kiro", "secrets.scan-file.hook.opencode",
		}},
		{name: "a build without the features", build: func() *cobra.Command {
			root := &cobra.Command{Use: "nullify"}
			root.AddCommand(&cobra.Command{Use: "doctor"}, &cobra.Command{Use: "chat"})
			return root
		}, want: nil},
		{name: "a build with every feature", build: func() *cobra.Command {
			root := &cobra.Command{Use: "nullify"}
			chatCmd, doctor := &cobra.Command{Use: "chat"}, &cobra.Command{Use: "doctor"}
			packages, check := &cobra.Command{Use: "packages"}, &cobra.Command{Use: "check"}
			secrets, scanFile := &cobra.Command{Use: "secrets"}, &cobra.Command{Use: "scan-file"}
			chatCmd.Flags().Bool("ide", false, "")
			doctor.Flags().Bool("managed", false, "")
			doctor.Flags().Bool("report", false, "")
			check.Flags().Bool("json", false, "")
			check.Flags().String("hook", "", "")
			scanFile.Flags().String("hook", "", "")
			packages.AddCommand(check)
			secrets.AddCommand(scanFile)
			root.AddCommand(chatCmd, doctor, packages, secrets)
			return root
		}, want: []string{
			"chat.ide.v1", "doctor.managed", "doctor.managed.report",
			"packages.check.hook.antigravity", "packages.check.hook.claude-code", "packages.check.hook.codex", "packages.check.hook.copilot", "packages.check.hook.cursor", "packages.check.hook.devin", "packages.check.hook.gemini", "packages.check.hook.junie", "packages.check.hook.kiro", "packages.check.hook.opencode",
			"packages.check.json.v1",
			"secrets.scan-file.hook.antigravity", "secrets.scan-file.hook.claude-code", "secrets.scan-file.hook.codex", "secrets.scan-file.hook.copilot", "secrets.scan-file.hook.cursor", "secrets.scan-file.hook.devin", "secrets.scan-file.hook.gemini", "secrets.scan-file.hook.junie", "secrets.scan-file.hook.kiro", "secrets.scan-file.hook.opencode",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, capabilities(tt.build()))
		})
	}
}
