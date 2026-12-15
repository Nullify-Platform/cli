package deployment

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestCommandKeepsTheK8sCommands keeps every command and flag of the earlier
// `nullify k8s` group under its names.
func TestCommandKeepsTheK8sCommands(t *testing.T) {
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
		"info":           nil,
		"doctor":         {"in-cluster"},
		"status":         nil,
		"health":         nil,
		"test":           {"smoke"},
		"support-bundle": {"summary-only"},
		"update":         {"apply", "backup-dir", "backup-recipient", "backup-skip-databases", "chart", "values"},
		"upgrade":        {"apply", "backup-dir", "backup-recipient", "backup-skip-databases", "chart", "values"},
		"install":        {"license"},
		"license":        nil,
	} {
		cmd, _, err := root.Find([]string{"k8s", command})
		require.NoError(t, err, command)
		require.NotEqual(t, "selfhosted", cmd.Name(), command)
		for _, flag := range flags {
			require.NotNil(t, cmd.Flag(flag), "%s --%s", command, flag)
		}
	}
}
