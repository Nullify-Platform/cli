package mcp

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/selfhostedtools"
)

// fakeSelfhostedCommand is a command group with status and upgrade. Each
// apply of the upgrade adds one to the revision.
func fakeSelfhostedCommand(revision *int, ran *[]string) selfhostedtools.NewCommand {
	return func() *cobra.Command {
		group := &cobra.Command{Use: "selfhosted"}
		group.PersistentFlags().String("output", "", "")
		group.PersistentFlags().String("namespace", "", "")
		group.AddCommand(&cobra.Command{Use: "status", RunE: func(cmd *cobra.Command, _ []string) error {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), `{"schema":"nullify.selfhosted/v1","ok":true,"data":{"release":"nullify","revision":%d}}`, *revision)
			return nil
		}})
		upgrade := &cobra.Command{Use: "upgrade", RunE: func(cmd *cobra.Command, _ []string) error {
			to, _ := cmd.Flags().GetString("to")
			apply, _ := cmd.Flags().GetBool("apply")
			*ran = append(*ran, fmt.Sprintf("upgrade to=%s apply=%t", to, apply))
			if apply {
				*revision++
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), `{"schema":"nullify.selfhosted/v1","ok":true,"data":{"to":%q,"dryRun":%t}}`, to, !apply)
			return nil
		}}
		upgrade.Flags().String("to", "", "")
		upgrade.Flags().String("backup-dir", "", "")
		upgrade.Flags().String("backup-recipient", "", "")
		upgrade.Flags().Bool("apply", false, "")
		upgrade.Flags().Bool("yes", false, "")
		group.AddCommand(upgrade)
		return group
	}
}

func TestSelfhostedToolSets(t *testing.T) {
	reads := []string{}
	for _, name := range selfhostedtools.Names(false) {
		reads = append(reads, "selfhosted_"+name)
	}
	tests := []struct {
		set  ToolSet
		want []string
	}{
		{set: ToolSetSelfhosted, want: reads},
		{set: ToolSetSelfhostedWrite, want: append(slices.Clone(reads), selfhostedApplyTool, selfhostedPlanTool)},
	}
	for _, tt := range tests {
		t.Run(string(tt.set), func(t *testing.T) {
			res := call(t, NewSelfhostedServer(tt.set, nil), "tools/list", map[string]any{})

			var names []string
			for _, tool := range res.Result.Tools {
				names = append(names, tool.Name)
				require.NotContains(t, tool.InputSchema.Properties, orgArg)
			}
			require.ElementsMatch(t, tt.want, names)
		})
	}
}

func TestSelfhostedReadTool(t *testing.T) {
	revision, ran := 4, []string{}
	s := NewSelfhostedServer(ToolSetSelfhosted, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, "selfhosted_status", map[string]any{"namespace": "prod"})
	require.False(t, res.Result.IsError, res.Result.Content)
	require.JSONEq(t, `{"command":"nullify selfhosted status --namespace=prod --output json","result":{"schema":"nullify.selfhosted/v1","ok":true,"data":{"release":"nullify","revision":4}}}`,
		res.Result.Content[0].Text)

	res = callTool(t, s, "selfhosted_status", map[string]any{"force": true})
	require.True(t, res.Result.IsError)
	require.Equal(t, `Error: invalid arguments: status does not take "force"`, res.Result.Content[0].Text)
}

func TestSelfhostedPlanAndApply(t *testing.T) {
	revision, ran := 4, []string{}
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "upgrade", "args": map[string]any{"version": "1.42.0", "backup_dir": "backup", "backup_recipient": "cert.pem"}})
	require.False(t, res.Result.IsError, res.Result.Content)
	var plan selfhostedtools.Plan
	require.NoError(t, json.Unmarshal([]byte(res.Result.Content[0].Text), &plan))
	require.Equal(t, "nullify selfhosted upgrade --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes", plan.Apply)
	require.JSONEq(t, `{"schema":"nullify.selfhosted/v1","ok":true,"data":{"to":"1.42.0","dryRun":true}}`, string(plan.Preview.Result))

	res = callTool(t, s, selfhostedApplyTool, map[string]any{"plan_id": plan.ID, "confirm": false})
	require.Equal(t, "Error: apply needs confirm set to true", res.Result.Content[0].Text)

	res = callTool(t, s, selfhostedApplyTool, map[string]any{"plan_id": plan.ID, "confirm": true})
	require.False(t, res.Result.IsError, res.Result.Content)
	require.JSONEq(t, `{"command":"nullify selfhosted upgrade --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes --output json","result":{"schema":"nullify.selfhosted/v1","ok":true,"data":{"to":"1.42.0","dryRun":false}}}`,
		res.Result.Content[0].Text)

	res = callTool(t, s, selfhostedApplyTool, map[string]any{"plan_id": plan.ID, "confirm": true})
	require.Equal(t, "Error: unknown or expired plan; make a new plan", res.Result.Content[0].Text)
	require.Equal(t, []string{"upgrade to=1.42.0 apply=false", "upgrade to=1.42.0 apply=true"}, ran)
}

func TestSelfhostedApplyRefusesAStalePlan(t *testing.T) {
	revision, ran := 4, []string{}
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "upgrade", "args": map[string]any{"version": "1.42.0", "backup_dir": "backup", "backup_recipient": "cert.pem"}})
	var plan selfhostedtools.Plan
	require.NoError(t, json.Unmarshal([]byte(res.Result.Content[0].Text), &plan))
	revision++

	res = callTool(t, s, selfhostedApplyTool, map[string]any{"plan_id": plan.ID, "confirm": true})
	require.Equal(t, "Error: the installation changed after the plan; make a new plan", res.Result.Content[0].Text)
	require.Equal(t, []string{"upgrade to=1.42.0 apply=false"}, ran)
}

func TestSelfhostedPlanRefusesAReadAction(t *testing.T) {
	revision, ran := 4, []string{}
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "status"})
	require.Equal(t, "Error: status: this action changes nothing; run it directly", res.Result.Content[0].Text)
}

func TestSelfhostedToolsWithoutARunner(t *testing.T) {
	res := callTool(t, NewServer(nil, ToolSetSelfhosted, Orgs{}, Defaults{}), "selfhosted_status", map[string]any{})
	require.Equal(t, "Error: selfhosted tools are not available in this server", res.Result.Content[0].Text)
}
