package deployment

import (
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestCommandNamesAndAliases checks that selfhosted, k8s and self-hosted name
// the same command group, with the target flags on the group.
func TestCommandNamesAndAliases(t *testing.T) {
	root := &cobra.Command{Use: "nullify"}
	root.AddCommand(NewCommand(func() (string, string) { return "", "" }))

	for _, name := range []string{"selfhosted", "k8s", "self-hosted"} {
		group, _, err := root.Find([]string{name})
		require.NoError(t, err)
		require.Equal(t, "selfhosted", group.Name())
		for _, flag := range []string{"kube-context", "namespace", "release"} {
			require.NotNil(t, group.PersistentFlags().Lookup(flag), flag)
		}
	}

	for command, flags := range map[string][]string{
		"upgrade": {"apply", "to", "backup-dir", "backup-recipient"},
		"install": {"apply", "license", "values"},
	} {
		cmd, _, err := root.Find([]string{"k8s", command})
		require.NoError(t, err, command)
		require.Equal(t, command, cmd.Name())
		for _, flag := range flags {
			require.NotNil(t, cmd.Flag(flag), "%s --%s", command, flag)
		}
	}

	update, _, err := root.Find([]string{"selfhosted", "update"})
	require.NoError(t, err)
	var names []string
	for _, sub := range update.Commands() {
		names = append(names, sub.Name())
	}
	require.ElementsMatch(t, []string{"check", "notes"}, names, "update has only the check and notes subcommands")

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"selfhosted", "update"})
	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), "Available Commands:")

	root.SetArgs([]string{"selfhosted", "update", "__unknown__"})
	require.ErrorContains(t, root.Execute(), `unknown command "__unknown__"`)
}
