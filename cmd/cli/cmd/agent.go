package cmd

import (
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newAgentCmd()) }

func newAgentCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "agent",
		Short: "Link this machine to Nullify so its agent sessions show and take commands everywhere",
		Long: "Enrol this machine as an agent host. The Nullify daemon then links to Nullify over an outbound connection, " +
			"reports its agent sessions and takes commands and answers from the web, desktop, mobile, Slack and Teams.",
	}
	addAgentHostCommands(root)
	addAgentHookCommands(root)
	return root
}
