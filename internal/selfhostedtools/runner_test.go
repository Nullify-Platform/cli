package selfhostedtools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// fakeCluster is a fake command registry: one command for each action path,
// with the flags that the actions use, and handlers that read and change the
// fake state.
type fakeCluster struct {
	revision int
	status   string // status output; empty: the default
	failWith error
	logLines int
	calls    []string
}

func (f *fakeCluster) newCommand() *cobra.Command {
	group := &cobra.Command{Use: "selfhosted"}
	group.PersistentFlags().String("output", "text", "")
	for _, p := range targetParams {
		group.PersistentFlags().String(strings.TrimPrefix(p.Flag, "--"), "", "")
	}
	for _, a := range Actions() {
		parent := group
		for _, name := range a.Command[:len(a.Command)-1] {
			parent = child(parent, name)
		}
		leaf := child(parent, a.Command[len(a.Command)-1])
		leaf.Flags().Bool("apply", false, "")
		leaf.Flags().Bool("yes", false, "")
		for _, p := range a.Params {
			switch {
			case p.Flag == "":
			case p.Kind == KindBool:
				leaf.Flags().Bool(strings.TrimPrefix(p.Flag, "--"), false, "")
			default:
				leaf.Flags().String(strings.TrimPrefix(p.Flag, "--"), "", "")
			}
		}
		leaf.RunE = f.handler(a)
	}
	return group
}

func child(parent *cobra.Command, name string) *cobra.Command {
	for _, c := range parent.Commands() {
		if c.Name() == name {
			return c
		}
	}
	c := &cobra.Command{Use: name}
	parent.AddCommand(c)
	return c
}

func (f *fakeCluster) handler(a Action) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		if output, _ := cmd.Flags().GetString("output"); output != "json" {
			return errors.New("want --output json")
		}
		apply, _ := cmd.Flags().GetBool("apply")
		yes, _ := cmd.Flags().GetBool("yes")
		f.calls = append(f.calls, fmt.Sprintf("%s apply=%t yes=%t args=%v", a.Name, apply, yes, args))

		out := cmd.OutOrStdout()
		switch {
		case f.failWith != nil:
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "helm said: password=hunter2")
			return f.failWith
		case a.Name == "status" && f.status != "":
			_, _ = fmt.Fprint(out, f.status)
		case a.Name == "status":
			_, _ = fmt.Fprintf(out, `{"release":"nullify","revision":%d,"version":"1.41.0","password":"hunter2"}`, f.revision)
		case a.Name == "logs":
			for i := range f.logLines {
				_, _ = fmt.Fprintf(out, "line %05d of the api log\n", i)
			}
		case a.Write && apply:
			f.revision++
			_, _ = fmt.Fprintf(out, `{"applied":%q}`, a.Name)
		case a.Write:
			_, _ = fmt.Fprintf(out, `{"dryRun":true,"action":%q,"steps":["backup","helm upgrade"]}`, a.Name)
		default:
			_, _ = fmt.Fprintf(out, `{"action":%q}`, a.Name)
		}
		return nil
	}
}

func TestReadRunsTheCommandWithJSONOutput(t *testing.T) {
	f := &fakeCluster{revision: 3}
	r := NewRunner(f.newCommand)

	out, err := r.Read(context.Background(), "status", Args{"namespace": "prod"})
	require.ErrorIs(t, err, nil)
	require.Equal(t, "nullify selfhosted status --namespace=prod --output json", out.Command)
	require.JSONEq(t, `{"release":"nullify","revision":3,"version":"1.41.0","password":"[REDACTED]"}`, string(out.Result))
	require.Equal(t, []string{"status apply=false yes=false args=[]"}, f.calls)
}

func TestReadLogsKeepsTheEnd(t *testing.T) {
	f := &fakeCluster{logLines: 5000}
	r := NewRunner(f.newCommand)

	out, err := r.Read(context.Background(), "logs", Args{"component": "api", "tail": float64(2000)})
	require.ErrorIs(t, err, nil)
	require.Equal(t, "nullify selfhosted logs --tail=2000 api --output json", out.Command)
	require.True(t, out.Truncated)
	require.LessOrEqual(t, len(out.Text), MaxOutputBytes)
	require.True(t, strings.HasSuffix(out.Text, "line 04999 of the api log\n"))
}

func TestReadRefusals(t *testing.T) {
	tests := []struct {
		name    string
		action  string
		args    Args
		wantErr error
	}{
		{name: "unknown action", action: "uninstall", wantErr: ErrUnknownAction},
		{name: "write action", action: "upgrade", args: Args{"version": "1.42.0"}, wantErr: ErrWriteAction},
		{name: "unknown parameter", action: "status", args: Args{"force": true}, wantErr: ErrInvalidArgs},
		{name: "missing required", action: "logs", wantErr: ErrInvalidArgs},
		{name: "value is a flag", action: "logs", args: Args{"component": "--all-namespaces"}, wantErr: ErrInvalidArgs},
		{name: "control character", action: "logs", args: Args{"component": "api\nx"}, wantErr: ErrInvalidArgs},
		{name: "wrong type", action: "logs", args: Args{"component": "api", "tail": "10"}, wantErr: ErrInvalidArgs},
		{name: "out of range", action: "logs", args: Args{"component": "api", "tail": float64(5000)}, wantErr: ErrInvalidArgs},
		{name: "not an integer", action: "logs", args: Args{"component": "api", "tail": 1.5}, wantErr: ErrInvalidArgs},
		{name: "empty string", action: "status", args: Args{"release": " "}, wantErr: ErrInvalidArgs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{}
			_, err := NewRunner(f.newCommand).Read(context.Background(), tt.action, tt.args)
			require.ErrorIs(t, err, tt.wantErr)
			require.Empty(t, f.calls)
		})
	}
}

func TestArgv(t *testing.T) {
	tests := []struct {
		name   string
		action string
		args   Args
		want   []string
	}{
		{name: "false boolean adds no flag", action: "update_check", args: Args{"offline": false}, want: []string{"update", "check"}},
		{name: "true boolean", action: "update_check", args: Args{"offline": true}, want: []string{"update", "check", "--offline=true"}},
		{name: "null is left out", action: "update_notes", args: Args{"version": nil}, want: []string{"update", "notes"}},
		{name: "positional after flags", action: "license_install", args: Args{"file": "nullify-license.json", "kube_context": "prod"},
			want: []string{"license", "install", "--kube-context=prod", "nullify-license.json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, ok := Lookup(tt.action)
			require.True(t, ok)
			got, err := a.argv(tt.args)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestPlanThenApply(t *testing.T) {
	f := &fakeCluster{revision: 7}
	r := NewRunner(f.newCommand)
	ctx := context.Background()

	plan, err := r.Plan(ctx, "upgrade", Args{"version": "1.42.0"})
	require.ErrorIs(t, err, nil)
	require.Len(t, plan.ID, 32)
	require.Equal(t, "nullify selfhosted upgrade --to=1.42.0 --apply --yes", plan.Apply)
	require.JSONEq(t, `{"dryRun":true,"action":"upgrade","steps":["backup","helm upgrade"]}`, string(plan.Preview.Result))

	out, err := r.Apply(ctx, plan.ID, true)
	require.ErrorIs(t, err, nil)
	require.JSONEq(t, `{"applied":"upgrade"}`, string(out.Result))
	require.Equal(t, []string{
		"status apply=false yes=false args=[]",
		"upgrade apply=false yes=false args=[]",
		"status apply=false yes=false args=[]",
		"upgrade apply=true yes=true args=[]",
	}, f.calls)

	_, err = r.Apply(ctx, plan.ID, true)
	require.ErrorIs(t, err, ErrUnknownPlan)
}

func TestPlanIDDependsOnActionArgsAndFacts(t *testing.T) {
	f := &fakeCluster{revision: 1}
	r := NewRunner(f.newCommand)
	ctx := context.Background()

	a, err := r.Plan(ctx, "upgrade", Args{"version": "1.42.0"})
	require.ErrorIs(t, err, nil)
	same, err := r.Plan(ctx, "upgrade", Args{"version": "1.42.0"})
	require.ErrorIs(t, err, nil)
	otherArgs, err := r.Plan(ctx, "upgrade", Args{"version": "1.43.0"})
	require.ErrorIs(t, err, nil)
	f.revision = 2
	otherFacts, err := r.Plan(ctx, "upgrade", Args{"version": "1.42.0"})
	require.ErrorIs(t, err, nil)

	require.Equal(t, a.ID, same.ID)
	require.NotEqual(t, a.ID, otherArgs.ID)
	require.NotEqual(t, a.ID, otherFacts.ID)
}

func TestApplyRefusals(t *testing.T) {
	tests := []struct {
		name    string
		change  func(f *fakeCluster, r *Runner)
		id      func(plan Plan) string
		confirm bool
		wantErr error
	}{
		{name: "not confirmed", confirm: false, wantErr: ErrNotConfirmed},
		{name: "unknown plan", id: func(Plan) string { return "0123" }, confirm: true, wantErr: ErrUnknownPlan},
		{name: "installation changed", change: func(f *fakeCluster, _ *Runner) { f.revision++ }, confirm: true, wantErr: ErrStalePlan},
		{name: "expired", change: func(_ *fakeCluster, r *Runner) {
			r.now = func() time.Time { return time.Now().Add(planTTL + time.Second) }
		}, confirm: true, wantErr: ErrUnknownPlan},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{revision: 1}
			r := NewRunner(f.newCommand)
			plan, err := r.Plan(context.Background(), "maintenance_on", nil)
			require.ErrorIs(t, err, nil)
			if tt.change != nil {
				tt.change(f, r)
			}
			id := plan.ID
			if tt.id != nil {
				id = tt.id(plan)
			}

			_, err = r.Apply(context.Background(), id, tt.confirm)
			require.ErrorIs(t, err, tt.wantErr)
			require.NotContains(t, f.calls, "maintenance_on apply=true yes=true args=[]")
		})
	}
}

func TestPlanRefusals(t *testing.T) {
	tests := []struct {
		name    string
		action  string
		status  string
		args    Args
		wantErr error
	}{
		{name: "read action", action: "status", wantErr: ErrReadAction},
		{name: "unknown action", action: "uninstall", wantErr: ErrUnknownAction},
		{name: "missing version", action: "upgrade", wantErr: ErrInvalidArgs},
		{name: "status not JSON", action: "migrate_up", status: "release nullify", wantErr: ErrNoFacts},
		{name: "status without facts", action: "migrate_up", status: `{"pods":3}`, wantErr: ErrNoFacts},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{status: tt.status}
			_, err := NewRunner(f.newCommand).Plan(context.Background(), tt.action, tt.args)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestCommandFailureIsRedacted(t *testing.T) {
	f := &fakeCluster{failWith: errors.New("release not found")}

	_, err := NewRunner(f.newCommand).Read(context.Background(), "health", nil)
	require.ErrorIs(t, err, ErrCommandFailed)
	require.Equal(t, "selfhosted command failed: release not found\nhelm said: password=[REDACTED]", err.Error())
}

func TestCommandPanicIsAnError(t *testing.T) {
	newCommand := func() *cobra.Command {
		group := &cobra.Command{Use: "selfhosted"}
		group.PersistentFlags().String("output", "", "")
		group.AddCommand(&cobra.Command{Use: "health", RunE: func(*cobra.Command, []string) error { panic("boom") }})
		return group
	}

	_, err := NewRunner(newCommand).Read(context.Background(), "health", nil)
	require.ErrorIs(t, err, ErrCommandFailed)
}

func TestNoActionUninstallsOrForces(t *testing.T) {
	forbiddenCommands := []string{"uninstall", "purge", "keys", "unlock"}
	forbiddenFlags := []string{"--force", "--purge", "--confirm-release", "--no-backup", "--apply", "--yes", "--output"}
	for _, a := range Actions() {
		for _, word := range a.Command {
			require.NotContains(t, forbiddenCommands, word, a.Name)
		}
		for _, p := range a.AllParams() {
			require.NotContains(t, forbiddenFlags, p.Flag, a.Name)
		}
	}
}

func TestActionNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range Actions() {
		require.False(t, seen[a.Name], a.Name)
		seen[a.Name] = true
	}
}
