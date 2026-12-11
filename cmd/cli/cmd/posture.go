package cmd

import (
	"encoding/json"

	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var postureCmd = &cobra.Command{
	Use:   "posture",
	Short: "Count the open findings of this repository or your organisation",
	Long: `Count the open findings by priority, and those past their SLA, for the repository of the git remote.
With --all, or outside a git repository, count them for the whole organisation. The counts cover triaged findings.`,
	Example: "  nullify posture\n  nullify posture --all -o json",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		all, _ := cmd.Flags().GetBool("all")
		repo := ""
		if !all {
			repo = lib.DetectRepoFullNameFromGit()
		}

		authCtx, err := resolveCommandAuth(cmd.Context())
		if err != nil {
			return err
		}
		p, err := seccmd.ReadPosture(cmd.Context(), authCtx.APIClient(), repo)
		if err != nil {
			return securityError(err)
		}
		data, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return printView(cmd, data, func() (string, error) { return p.Text(), nil })
	},
}

func init() {
	rootCmd.AddCommand(postureCmd)
	postureCmd.Flags().Bool("all", false, "Count for the whole organisation")
}
