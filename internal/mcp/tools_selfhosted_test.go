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
		group.PersistentFlags().String("kube-context", "", "")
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
		if name != "apply_status" {
			reads = append(reads, "selfhosted_"+name)
		}
	}
	tests := []struct {
		set  ToolSet
		want []string
	}{
		{set: ToolSetSelfhosted, want: reads},
		{set: ToolSetSelfhostedWrite, want: append(slices.Clone(reads), selfhostedApplyTool, selfhostedPlanTool, "selfhosted_apply_status")},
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
	t.Setenv("K8S_CONTEXT", "test")
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "upgrade", "args": map[string]any{"version": "1.42.0", "backup_dir": "backup", "backup_recipient": "cert.pem"}})
	require.False(t, res.Result.IsError, res.Result.Content)
	var plan selfhostedtools.Plan
	require.NoError(t, json.Unmarshal([]byte(res.Result.Content[0].Text), &plan))
	require.Equal(t, "nullify selfhosted upgrade --kube-context=test --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes", plan.Apply)
	require.JSONEq(t, `{"schema":"nullify.selfhosted/v1","ok":true,"data":{"to":"1.42.0","dryRun":true}}`, string(plan.Preview.Result))

	require.Equal(t, "Runs nullify selfhosted upgrade --kube-context=test --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes on the installation with release nullify, revision 4.", plan.Summary)
	apply := map[string]any{"plan_id": plan.ID, "action": plan.Action, "args": map[string]any(plan.Args), "confirm": false}

	res = callTool(t, s, selfhostedApplyTool, apply)
	require.Equal(t, "Error: apply needs confirm set to true", res.Result.Content[0].Text)

	apply["confirm"] = true
	res = callTool(t, s, selfhostedApplyTool, apply)
	require.False(t, res.Result.IsError, res.Result.Content)
	var out selfhostedtools.Output
	require.NoError(t, json.Unmarshal([]byte(res.Result.Content[0].Text), &out))
	require.Equal(t, "nullify selfhosted upgrade --kube-context=test --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes --output json", out.Command)
	require.JSONEq(t, `{"schema":"nullify.selfhosted/v1","ok":true,"data":{"to":"1.42.0","dryRun":false}}`, string(out.Result))
	require.Len(t, out.OperationID, 16)
	require.False(t, out.Running)

	res = callTool(t, s, selfhostedApplyTool, apply)
	require.Equal(t, "Error: unknown or expired plan; make a new plan", res.Result.Content[0].Text)
	require.Equal(t, []string{"upgrade to=1.42.0 apply=false", "upgrade to=1.42.0 apply=true"}, ran)
}

func TestSelfhostedApplyRefusesAStalePlan(t *testing.T) {
	revision, ran := 4, []string{}
	t.Setenv("K8S_CONTEXT", "test")
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "upgrade", "args": map[string]any{"version": "1.42.0", "backup_dir": "backup", "backup_recipient": "cert.pem"}})
	var plan selfhostedtools.Plan
	require.NoError(t, json.Unmarshal([]byte(res.Result.Content[0].Text), &plan))
	revision++

	res = callTool(t, s, selfhostedApplyTool, map[string]any{"plan_id": plan.ID, "action": plan.Action, "args": map[string]any(plan.Args), "confirm": true})
	require.Equal(t, "Error: the installation changed after the plan; make a new plan", res.Result.Content[0].Text)
	require.Equal(t, []string{"upgrade to=1.42.0 apply=false"}, ran)
}

func TestSelfhostedPlanRefusesAReadAction(t *testing.T) {
	revision, ran := 4, []string{}
	t.Setenv("K8S_CONTEXT", "test")
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "status"})
	require.Equal(t, "Error: status: this action changes nothing; run it directly", res.Result.Content[0].Text)
}

func TestSelfhostedToolsWithoutARunner(t *testing.T) {
	res := callTool(t, NewServer(nil, ToolSetSelfhosted, Orgs{}, Defaults{}), "selfhosted_status", map[string]any{})
	require.Equal(t, "Error: selfhosted tools are not available in this server", res.Result.Content[0].Text)
}

func TestSelfhostedApplyNeedsTheActionAndArgsOfThePlan(t *testing.T) {
	revision, ran := 4, []string{}
	t.Setenv("K8S_CONTEXT", "test")
	s := NewSelfhostedServer(ToolSetSelfhostedWrite, selfhostedtools.NewRunner(fakeSelfhostedCommand(&revision, &ran)))

	res := callTool(t, s, selfhostedPlanTool, map[string]any{"action": "upgrade", "args": map[string]any{"version": "1.42.0", "backup_dir": "backup", "backup_recipient": "cert.pem"}})
	var plan selfhostedtools.Plan
	require.NoError(t, json.Unmarshal([]byte(res.Result.Content[0].Text), &plan))

	res = callTool(t, s, selfhostedApplyTool, map[string]any{"plan_id": plan.ID, "action": "upgrade",
		"args": map[string]any{"version": "1.43.0", "backup_dir": "backup", "backup_recipient": "cert.pem"}, "confirm": true})
	require.True(t, res.Result.IsError)
	require.Contains(t, res.Result.Content[0].Text, "the action and args of the apply are not those of the plan")
	require.Equal(t, []string{"upgrade to=1.42.0 apply=false"}, ran)
}

func TestSelfhostedProbesHaveNoReadOnlyHint(t *testing.T) {
	hints := map[string]bool{}
	for name, tool := range NewSelfhostedServer(ToolSetSelfhosted, nil).ListTools() {
		require.NotNil(t, tool.Tool.Annotations.ReadOnlyHint, name)
		hints[name] = *tool.Tool.Annotations.ReadOnlyHint
	}
	for _, name := range []string{"selfhosted_health", "selfhosted_doctor", "selfhosted_diagnose", "selfhosted_migrate_plan"} {
		require.False(t, hints[name], name)
	}
	require.True(t, hints["selfhosted_status"])
	require.True(t, hints["selfhosted_logs"])
}
