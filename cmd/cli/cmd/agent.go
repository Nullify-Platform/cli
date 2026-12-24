package cmd

import (
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(newAgentCmd(), newSandboxCmd()) }

const agentHostServerRequirement = "Agent hosts need a Nullify server that supports them, and this support is not generally available yet. " +
	"On a server without it, 'nullify agent enroll' stops with an error and does not enrol this machine."

func newAgentCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "agent",
		Short: "Run and manage agent sessions, and link this machine to Nullify",
		Long: "Start, watch and control the agent sessions of your organization, wherever they run: in the Nullify sandbox, " +
			"or on a linked laptop or server. 'nullify agent list' shows them all, and each command takes a session id.\n\n" +
			"'nullify session' is different: it only holds the native agent sessions of this machine and does not use Nullify.\n\n" +
			"Enrol this machine as an agent host. The Nullify daemon then links to Nullify over an outbound connection, " +
			"reports its agent sessions and takes commands and answers from the web, desktop, mobile, Slack and Teams.\n\n" +
			agentHostServerRequirement,
	}
	addAgentSessionCommands(root)
	addAgentHostCommands(root)
	addAgentHookCommands(root)
	return root
}

// newSandboxCmd names the command that replaced each 'nullify sandbox' command.
func newSandboxCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "sandbox",
		Short:              "Replaced by 'nullify agent'",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(*cobra.Command, []string) error {
			return usageError("'nullify sandbox' is now 'nullify agent': create is start, get is show, logs is follow, steer is send, approve and deny are answer, and pr is publish")
		},
	}
}
