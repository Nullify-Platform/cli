package cmd

import (
	"bytes"
	"context"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// runCLI runs the command line as the binary does and returns its output.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	resetRootCommand(t)
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(args)

	err = execute(context.Background())

	return out.String(), errOut.String(), err
}

func TestCommandGroupsRefuseUnknownSubcommands(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "an unknown API service", args: []string{"api", "no-such-service"}, want: `unknown command "no-such-service" for "nullify api"`},
		{name: "an unknown API command", args: []string{"api", "admin", "no-such-command"}, want: `unknown command "no-such-command" for "nullify api admin"`},
		{name: "an unknown API command with flags", args: []string{"api", "admin", "no-such-command", "--limit", "5"}, want: `unknown command "no-such-command" for "nullify api admin"`},
		{name: "a global flag first", args: []string{"--output", "json", "api", "admin", "no-such-command"}, want: `unknown command "no-such-command" for "nullify api admin"`},
		{name: "a typo gets a suggestion", args: []string{"api", "admn"}, want: "Did you mean this?\n\tadmin\n"},
		{name: "a group outside api", args: []string{"firewall", "no-such-command"}, want: `unknown command "no-such-command" for "nullify firewall"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := runCLI(t, tt.args...)

			require.Error(t, err)
			require.Equal(t, ExitUsageError, ExitCodeForError(err))
			require.Contains(t, stderr, tt.want)
			require.Empty(t, stdout)
		})
	}
}

func TestCommandGroupKeepsTheUnknownFlagError(t *testing.T) {
	_, stderr, err := runCLI(t, "api", "--no-such-flag")

	require.Error(t, err)
	require.Contains(t, stderr, "unknown flag: --no-such-flag")
}

func TestEveryCommandGroupRefusesAnUnknownSubcommand(t *testing.T) {
	_, _, err := runCLI(t, "api")
	require.NoError(t, err)

	walkCommands(rootCmd, func(cmd *cobra.Command) {
		if !cmd.HasParent() || !cmd.HasSubCommands() {
			return
		}
		t.Run(cmd.CommandPath(), func(t *testing.T) {
			require.True(t, cmd.Runnable(), "a group that cannot run accepts every word")
			if isCommandGroup(cmd) {
				require.Equal(t, ExitUsageError, ExitCodeForError(cmd.ValidateArgs([]string{"no-such-command"})))
			}
		})
	})
}

func TestCommandGroupAlonePrintsHelp(t *testing.T) {
	prepare := rootCmd.PersistentPreRunE
	rootCmd.PersistentPreRunE = func(*cobra.Command, []string) error {
		t.Error("a group must not start the command setup")
		return nil
	}
	t.Cleanup(func() { rootCmd.PersistentPreRunE = prepare })

	for _, args := range [][]string{{"api"}, {"api", "admin"}, {"api", "admin", "--help"}, {"firewall"}} {
		t.Run(args[len(args)-1], func(t *testing.T) {
			stdout, stderr, err := runCLI(t, args...)

			require.NoError(t, err)
			require.Empty(t, stderr)
			require.Contains(t, stdout, " [command]\n")
			require.NotContains(t, stdout, "[flags]")
		})
	}
}

func TestGroupOfDeprecatedCommandsStaysHidden(t *testing.T) {
	root := &cobra.Command{Use: "test"}
	group := &cobra.Command{Use: "old"}
	group.AddCommand(&cobra.Command{Use: "run", Deprecated: "use new", Run: func(*cobra.Command, []string) {}})
	root.AddCommand(group)

	refuseUnknownSubcommands(root)

	require.False(t, group.IsAvailableCommand())
}
