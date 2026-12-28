package selfhostedtools

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	// statusError makes the status fail with this error and a failed check,
	// next to its data.
	statusError string
	// installed makes the dry run of install fail as on an installed release.
	installed bool
	// noConfirmation leaves the confirmation value out of the previews.
	noConfirmation bool
	failWith       error
	logLines       int
	// block, when set, holds each apply until it is closed.
	block chan struct{}
	// applyCtxErr is the error of the command context when an apply ended.
	applyCtxErr error

	mu    sync.Mutex
	calls []string
}

func (f *fakeCluster) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeCluster) newCommand() *cobra.Command {
	group := &cobra.Command{Use: "selfhosted"}
	group.PersistentFlags().String("output", "text", "")
	for _, p := range targetParams {
		group.PersistentFlags().String(strings.TrimPrefix(p.Flag, "--"), "", "")
	}
	for _, a := range Actions() {
		if a.Local {
			continue
		}
		parent := group
		for _, name := range a.Command[:len(a.Command)-1] {
			parent = child(parent, name)
		}
		leaf := child(parent, a.Command[len(a.Command)-1])
		leaf.Flags().Bool("apply", false, "")
		leaf.Flags().Bool("yes", false, "")
		leaf.Flags().String("confirm-release", "", "")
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
		f.record(fmt.Sprintf("%s apply=%t yes=%t args=%v", a.Name, apply, yes, args))

		var data string
		var lines []string
		switch {
		case f.failWith != nil:
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "helm said: password=hunter2")
			writeEnvelope(cmd, false, f.failWith.Error(), "", nil)
			return f.failWith
		case a.Name == "status" && f.statusError != "":
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), `{"schema":%q,"ok":false,"error":%q,"data":%s,"checks":[{"check":"release","status":"FAIL","detail":"helm status failed"},{"check":"licence","status":"PASS"}]}`,
				EnvelopeSchema, f.statusError, cmp.Or(f.status, "null"))
			return errors.New(f.statusError)
		case a.Name == "status" && f.status != "" && json.Valid([]byte(f.status)):
			data = f.status
		case a.Name == "status" && f.status != "":
			lines = []string{f.status}
		case a.Name == "status":
			data = fmt.Sprintf(`{"release":"nullify","namespace":"nullify","revision":%d,"version":"1.41.0","password":"hunter2"}`, f.revision)
		case a.Name == "maintenance_status":
			data = `{"journal":{"operation":"maintenance","state":"held","steps":[]}}`
		case a.Name == "install" && !apply && f.installed:
			writeEnvelope(cmd, false, "release nullify exists", "", nil)
			return errors.New("release nullify exists")
		case a.Name == "install" && !apply:
			data = `{"apply":false,"installed":false,"release":"nullify","namespace":"nullify","chartVersion":"1.42.0","licenseId":"lic-9"}`
		case a.Name == "logs":
			for i := range f.logLines {
				lines = append(lines, fmt.Sprintf("line %05d of the api log", i))
			}
		case a.Write && apply:
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "step backup: token=hunter2")
			if f.block != nil {
				<-f.block
			}
			f.applyCtxErr = cmd.Context().Err()
			f.revision++
			data = fmt.Sprintf(`{"applied":%q}`, a.Name)
		case a.ConfirmRelease && !f.noConfirmation:
			data = `{"confirmRelease":"nullify/nullify@3f2a9c1b"}`
		case a.Write:
			data = fmt.Sprintf(`{"dryRun":true,"action":%q,"steps":["backup","helm upgrade"]}`, a.Name)
		default:
			data = fmt.Sprintf(`{"action":%q}`, a.Name)
		}
		writeEnvelope(cmd, true, "", data, lines)
		return nil
	}
}

// writeEnvelope prints the nullify.selfhosted/v1 envelope of a fake command.
func writeEnvelope(cmd *cobra.Command, ok bool, errText, data string, lines []string) {
	e := map[string]any{"schema": EnvelopeSchema, "command": cmd.CommandPath(), "ok": ok}
	if errText != "" {
		e["error"] = errText
	}
	if data != "" {
		e["data"] = json.RawMessage(data)
	}
	if lines != nil {
		e["output"] = lines
	}
	_ = json.NewEncoder(cmd.OutOrStdout()).Encode(e)
}

// dataOf returns the data of the envelope of out.
func dataOf(t *testing.T, out Output) string {
	t.Helper()
	var e envelope
	require.NoError(t, json.Unmarshal(out.Result, &e))
	require.Equal(t, EnvelopeSchema, e.Schema)
	require.True(t, e.OK)
	return string(e.Data)
}

func TestReadRunsTheCommandWithJSONOutput(t *testing.T) {
	f := &fakeCluster{revision: 3}
	r := newTestRunner(f.newCommand)

	out, err := r.Read(context.Background(), "status", Args{"namespace": "prod"})
	require.ErrorIs(t, err, nil)
	require.Equal(t, "nullify selfhosted status --namespace=prod --output json", out.Command)
	require.JSONEq(t, `{"release":"nullify","namespace":"nullify","revision":3,"version":"1.41.0","password":"[REDACTED]"}`, dataOf(t, out))
	require.Equal(t, []string{"status apply=false yes=false args=[]"}, f.calls)
}

func TestReadLogsKeepsTheEnd(t *testing.T) {
	f := &fakeCluster{logLines: 5000}
	r := newTestRunner(f.newCommand)

	out, err := r.Read(context.Background(), "logs", Args{"component": "api", "tail": float64(2000)})
	require.ErrorIs(t, err, nil)
	require.Equal(t, "nullify selfhosted logs --tail=2000 api --output json", out.Command)
	require.True(t, out.Truncated)
	require.LessOrEqual(t, len(out.Text), MaxOutputBytes)
	require.True(t, strings.HasSuffix(out.Text, "line 04999 of the api log"))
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
		{name: "boolean as a string", action: "doctor", args: Args{"no_pods": "true"}, wantErr: ErrInvalidArgs},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{}
			_, err := newTestRunner(f.newCommand).Read(context.Background(), tt.action, tt.args)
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
		{name: "backup list folder is positional", action: "backup_list", args: Args{"dir": "backups"}, want: []string{"backup", "list", "backups"}},
		{name: "license show without a file reads the installation", action: "license_show", want: []string{"license", "show"}},
		{name: "doctor without Pods", action: "doctor", args: Args{"no_pods": true}, want: []string{"doctor", "--no-pods=true"}},
		{name: "each value of a list is positional", action: "config_set", args: Args{"settings": []any{"smtp.host=mail", "smtp.port=587"}},
			want: []string{"config", "set", "smtp.host=mail", "smtp.port=587"}},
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

func TestPlanTakesTheConfirmationOfThePreview(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name           string
		noConfirmation bool
		wantErr        error
		wantApply      string
	}{
		{name: "the value that names the install", wantApply: "nullify selfhosted rollback --kube-context=prod --backup=" + dir + " --apply --yes --confirm-release=nullify/nullify@3f2a9c1b"},
		{name: "a preview without the value", noConfirmation: true, wantErr: ErrNoConfirmation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{revision: 3, noConfirmation: tt.noConfirmation}

			plan, err := newTestRunner(f.newCommand).Plan(t.Context(), "rollback", Args{"kube_context": "prod", "backup": dir})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantApply, plan.Apply)
		})
	}
}

// applyOf returns the confirmed apply of plan.
func applyOf(plan Plan) ApplyRequest {
	return ApplyRequest{PlanID: plan.ID, Action: plan.Action, Args: plan.Args, Confirm: true, Release: plan.ConfirmRelease}
}

func upgradeArgs(version string) Args {
	return Args{"version": version, "backup_dir": "backup", "backup_recipient": "cert.pem"}
}

func TestPlanThenApply(t *testing.T) {
	f := &fakeCluster{revision: 7}
	r := newTestRunner(f.newCommand)
	ctx := context.Background()

	plan, err := r.Plan(ctx, "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)
	require.Len(t, plan.ID, 32)
	require.Equal(t, "nullify selfhosted upgrade --kube-context=test --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes", plan.Apply)
	require.JSONEq(t, `{"dryRun":true,"action":"upgrade","steps":["backup","helm upgrade"]}`, dataOf(t, plan.Preview))

	out, err := r.Apply(ctx, applyOf(plan))
	require.ErrorIs(t, err, nil)
	require.JSONEq(t, `{"applied":"upgrade"}`, dataOf(t, out))
	require.Equal(t, []string{
		"status apply=false yes=false args=[]",
		"upgrade apply=false yes=false args=[]",
		"status apply=false yes=false args=[]",
		"upgrade apply=true yes=true args=[]",
	}, f.calls)

	_, err = r.Apply(ctx, applyOf(plan))
	require.ErrorIs(t, err, ErrUnknownPlan)
}

func TestPlanIDDependsOnActionArgsAndFacts(t *testing.T) {
	f := &fakeCluster{revision: 1}
	r := newTestRunner(f.newCommand)
	ctx := context.Background()

	a, err := r.Plan(ctx, "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)
	same, err := r.Plan(ctx, "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)
	otherArgs, err := r.Plan(ctx, "upgrade", upgradeArgs("1.43.0"))
	require.ErrorIs(t, err, nil)
	f.revision = 2
	otherFacts, err := r.Plan(ctx, "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)

	require.Equal(t, a.ID, same.ID)
	require.NotEqual(t, a.ID, otherArgs.ID)
	require.NotEqual(t, a.ID, otherFacts.ID)
}

func TestPlanOnAnInstallationThatIsNotHealthy(t *testing.T) {
	const facts = `{"release":"nullify","revision":7,"version":"1.41.0"}`
	dir := t.TempDir()
	tests := []struct {
		name        string
		action      string
		args        Args
		status      string
		wantWarning string
		wantErr     error
	}{
		{name: "rollback", action: "rollback", args: Args{"backup": dir}, status: facts, wantWarning: "The installation is not healthy:\nFAIL release: helm status failed"},
		{name: "restore", action: "restore", args: Args{"from": dir}, status: facts, wantWarning: "The installation is not healthy:\nFAIL release: helm status failed"},
		{name: "license_install", action: "license_install", args: Args{"file": dir}, status: facts, wantWarning: "The installation is not healthy:\nFAIL release: helm status failed"},
		{name: "config_set", action: "config_set", args: Args{"settings": []any{"a=1"}}, status: facts, wantWarning: "The installation is not healthy:\nFAIL release: helm status failed"},
		{name: "a status without facts", action: "rollback", args: Args{"backup": dir}, wantErr: ErrCommandFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{status: tt.status, statusError: "2 checks failed"}

			plan, err := newTestRunner(f.newCommand).Plan(t.Context(), tt.action, tt.args)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantWarning, plan.Warning)
		})
	}
}

func TestApplyAfterTheFailedChecksChanged(t *testing.T) {
	f := &fakeCluster{status: `{"revision":7}`, statusError: "2 checks failed"}
	r := newTestRunner(f.newCommand)
	plan, err := r.Plan(t.Context(), "maintenance_on", nil)
	require.NoError(t, err)

	f.statusError = ""
	_, err = r.Apply(t.Context(), applyOf(plan))
	require.NoError(t, err, "the plan is bound to the facts, not to the checks")
}

func TestLongReportKeepsTheFailedChecks(t *testing.T) {
	checks := make([]check, 0, 201)
	for i := range 200 {
		checks = append(checks, check{Check: fmt.Sprintf("node %d", i), Status: []string{checkPassed, checkWarning}[i%2], Detail: strings.Repeat("long detail ", 40)})
	}
	withFailure := slices.Insert(slices.Clone(checks), 100, check{Check: "database", Status: checkFailed, Detail: "refused password=hunter2", Fix: "renew the Secret"})

	tests := []struct {
		name   string
		checks []check
		ok     bool
		want   string
		text   func(out Output, err error) string
	}{
		{name: "a report with warnings", checks: checks, ok: true, want: "WARN node 1: long detail", text: func(out Output, _ error) string { return out.Text }},
		{name: "a report with a failure", checks: withFailure, want: "1 failed\nFAIL database: refused password=[REDACTED] Fix: renew the Secret\nWARN node 1: long detail",
			text: func(_ Output, err error) string {
				return strings.TrimPrefix(err.Error(), ErrCommandFailed.Error()+": ")
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestRunner(func() *cobra.Command {
				cmd := (&fakeCluster{}).newCommand()
				doctor, _, _ := cmd.Find([]string{"doctor"})
				doctor.RunE = func(cmd *cobra.Command, _ []string) error {
					return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"schema": EnvelopeSchema, "ok": tt.ok, "error": "1 failed", "checks": tt.checks})
				}
				return cmd
			})

			text := tt.text(r.Read(t.Context(), "doctor", nil))

			require.True(t, strings.HasPrefix(text, tt.want), text)
			require.Contains(t, text, "100 other checks passed or do not apply.")
			require.LessOrEqual(t, len(text), MaxOutputBytes)
		})
	}
}

func TestChecksTextCountsTheRowsThatDoNotFit(t *testing.T) {
	checks := []check{
		{Check: "first", Status: checkWarning}, {Check: "second", Status: checkFailed}, {Check: "third", Status: "NOT CHECKED", Detail: strings.Repeat("x", 80)}, {Check: "fourth", Status: checkSkipped},
	}

	require.Equal(t, "FAIL second\nWARN first\n1 more rows do not fit here.\n1 other checks passed or do not apply.", checksText(checks, 140))
}

func TestLongReadRunsInTheBackground(t *testing.T) {
	f := &fakeCluster{revision: 1}
	r := newTestRunner(func() *cobra.Command {
		cmd := f.newCommand()
		doctor, _, _ := cmd.Find([]string{"doctor"})
		doctor.RunE = func(cmd *cobra.Command, _ []string) error {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "waiting for the Pod")
			<-cmd.Context().Done()
			return cmd.Context().Err()
		}
		return cmd
	})
	r.applyWait = time.Millisecond

	out, err := r.StartRead(t.Context(), "doctor", nil)
	require.NoError(t, err)
	require.True(t, out.Running)
	require.Contains(t, out.Text, "apply_status with operation_id "+out.OperationID)
	require.Eventually(t, func() bool { return applyStatus(t, r, out.OperationID).Progress == "waiting for the Pod\n" }, 10*time.Second, 10*time.Millisecond)

	r.applyWait = 10 * time.Second
	plan, err := r.Plan(t.Context(), "maintenance_on", nil)
	require.NoError(t, err)
	_, err = r.Apply(t.Context(), applyOf(plan))
	require.NoError(t, err, "a read does not block an apply")

	r.Close()
	stopped := applyStatus(t, r, out.OperationID)
	require.Equal(t, stateFailed, stopped.State)
	require.Contains(t, stopped.Error, context.Canceled.Error())
}

func TestLongPlanIsReadFromTheStatus(t *testing.T) {
	f := &fakeCluster{revision: 1}
	release := make(chan struct{})
	r := newTestRunner(func() *cobra.Command {
		cmd := f.newCommand()
		status, _, _ := cmd.Find([]string{"status"})
		status.PreRun = func(*cobra.Command, []string) { <-release }
		return cmd
	})
	r.applyWait = time.Millisecond

	started, err := r.StartPlan(t.Context(), "maintenance_on", nil)
	require.NoError(t, err)
	require.True(t, started.Running)
	require.Nil(t, started.Plan)

	close(release)
	require.Eventually(t, func() bool { return applyStatus(t, r, started.OperationID).State == stateSucceeded }, 10*time.Second, 10*time.Millisecond)
	plan := applyStatus(t, r, started.OperationID).Plan
	require.NotNil(t, plan)
	r.applyWait = 10 * time.Second
	_, err = r.Apply(t.Context(), applyOf(*plan))
	require.NoError(t, err)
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
			r := newTestRunner(f.newCommand)
			plan, err := r.Plan(context.Background(), "maintenance_on", nil)
			require.ErrorIs(t, err, nil)
			if tt.change != nil {
				tt.change(f, r)
			}
			id := plan.ID
			if tt.id != nil {
				id = tt.id(plan)
			}

			_, err = r.Apply(context.Background(), ApplyRequest{PlanID: id, Action: plan.Action, Args: plan.Args, Confirm: tt.confirm})
			require.ErrorIs(t, err, tt.wantErr)
			require.NotContains(t, f.calls, "maintenance_on apply=true yes=true args=[]")
		})
	}
}

// TestApplyNeedsTheReleaseNameForAChangeThatCannotBeUndone checks that the
// caller gives the value of the preview: confirm alone does not run a rollback.
func TestApplyNeedsTheReleaseNameForAChangeThatCannotBeUndone(t *testing.T) {
	for _, tt := range []struct {
		name, release string
		wantErr       error
	}{
		{name: "no value", wantErr: ErrReleaseNotConfirmed},
		{name: "the release name alone", release: "nullify", wantErr: ErrReleaseNotConfirmed},
		{name: "the value of the preview", release: "nullify/nullify@3f2a9c1b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{revision: 1}
			r := newTestRunner(f.newCommand)
			plan, err := r.Plan(context.Background(), "rollback", Args{"backup": t.TempDir()})
			require.ErrorIs(t, err, nil)
			require.True(t, plan.NeedsConfirmRelease)

			_, err = r.Apply(context.Background(), ApplyRequest{PlanID: plan.ID, Action: plan.Action, Args: plan.Args, Confirm: true, Release: tt.release})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestDrainWaitsForTheRunningChange(t *testing.T) {
	f := &fakeCluster{revision: 1, block: make(chan struct{})}
	r := newTestRunner(f.newCommand)
	r.applyWait = time.Millisecond
	plan, err := r.Plan(context.Background(), "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)
	out, err := r.Apply(context.Background(), applyOf(plan))
	require.ErrorIs(t, err, nil)
	require.True(t, out.Running)

	time.AfterFunc(20*time.Millisecond, func() { close(f.block) })
	r.Drain(context.Background())

	require.Nil(t, r.running())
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
		{name: "one string for a list", action: "config_set", args: Args{"settings": "a=1"}, wantErr: ErrInvalidArgs},
		{name: "an empty list", action: "config_set", args: Args{"settings": []any{}}, wantErr: ErrInvalidArgs},
		{name: "a flag in a list", action: "config_set", args: Args{"settings": []any{"a=1", "--force"}}, wantErr: ErrInvalidArgs},
		{name: "status not JSON", action: "migrate_up", status: "release nullify", wantErr: ErrNoFacts},
		{name: "status without facts", action: "migrate_up", status: `{"pods":3}`, wantErr: ErrNoFacts},
		{name: "status names only the target", action: "migrate_up", status: `{"release":"nullify","namespace":"nullify","version":""}`, wantErr: ErrNoFacts},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{status: tt.status}
			_, err := newTestRunner(f.newCommand).Plan(context.Background(), tt.action, tt.args)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestCommandFailureIsRedacted(t *testing.T) {
	f := &fakeCluster{failWith: errors.New("release not found")}

	_, err := newTestRunner(f.newCommand).Read(context.Background(), "health", nil)
	require.ErrorIs(t, err, ErrCommandFailed)
	require.True(t, strings.HasPrefix(err.Error(), "selfhosted command failed: release not found\n{"), err.Error())
	require.True(t, strings.HasSuffix(err.Error(), "\nhelm said: password=[REDACTED]"), err.Error())
	require.NotContains(t, err.Error(), "hunter2")
}

func TestPlanAcceptsAStatusWithoutOptionalFacts(t *testing.T) {
	f := &fakeCluster{status: `{"release":"nullify","namespace":"nullify","revision":4}`}
	r := newTestRunner(f.newCommand)

	plan, err := r.Plan(context.Background(), "maintenance_on", nil)
	require.ErrorIs(t, err, nil)
	_, err = r.Apply(context.Background(), applyOf(plan))
	require.ErrorIs(t, err, nil)
}

func TestOKFalseIsAFailure(t *testing.T) {
	newCommand := func() *cobra.Command {
		group := &cobra.Command{Use: "selfhosted"}
		group.PersistentFlags().String("output", "", "")
		group.AddCommand(&cobra.Command{Use: "health", RunE: func(cmd *cobra.Command, _ []string) error {
			writeEnvelope(cmd, false, "2 checks failed", `{"checks":2}`, nil)
			return nil
		}})
		return group
	}

	_, err := newTestRunner(newCommand).Read(context.Background(), "health", nil)
	require.ErrorIs(t, err, ErrCommandFailed)
	require.ErrorContains(t, err, "2 checks failed")
}

func TestOutputWithoutTheEnvelopeIsAFailure(t *testing.T) {
	for _, printed := range []string{`{"release":"nullify","revision":3}`, `{"schema":"other/v1","ok":true}`, "release nullify"} {
		newCommand := func() *cobra.Command {
			group := &cobra.Command{Use: "selfhosted"}
			group.PersistentFlags().String("output", "", "")
			group.AddCommand(&cobra.Command{Use: "status", RunE: func(cmd *cobra.Command, _ []string) error {
				_, err := fmt.Fprint(cmd.OutOrStdout(), printed)
				return err
			}})
			return group
		}

		_, err := newTestRunner(newCommand).Read(context.Background(), "status", nil)
		require.ErrorIs(t, err, ErrCommandFailed, printed)
	}
}

func TestCommandPanicIsAnError(t *testing.T) {
	newCommand := func() *cobra.Command {
		group := &cobra.Command{Use: "selfhosted"}
		group.PersistentFlags().String("output", "", "")
		group.AddCommand(&cobra.Command{Use: "health", RunE: func(*cobra.Command, []string) error { panic("boom") }})
		return group
	}

	_, err := newTestRunner(newCommand).Read(context.Background(), "health", nil)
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

func TestApplyRefusesAnotherActionOrArgs(t *testing.T) {
	tests := []struct {
		name   string
		action string
		args   Args
	}{
		{name: "other action", action: "migrate_up", args: upgradeArgs("1.42.0")},
		{name: "other version", action: "upgrade", args: upgradeArgs("1.43.0")},
		{name: "other target", action: "upgrade", args: Args{"version": "1.42.0", "backup_dir": "backup", "backup_recipient": "cert.pem", "namespace": "other"}},
		{name: "no args", action: "upgrade"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{revision: 1}
			r := newTestRunner(f.newCommand)
			plan, err := r.Plan(context.Background(), "upgrade", upgradeArgs("1.42.0"))
			require.ErrorIs(t, err, nil)

			_, err = r.Apply(context.Background(), ApplyRequest{PlanID: plan.ID, Action: tt.action, Args: tt.args, Confirm: true})
			require.ErrorIs(t, err, ErrPlanMismatch)
			_, err = r.Apply(context.Background(), applyOf(plan))
			require.ErrorIs(t, err, ErrUnknownPlan, "a mismatch drops the plan")
			require.NotContains(t, f.calls, "upgrade apply=true yes=true args=[]")
		})
	}
}

func TestPlanSummaryNamesTheCommandAndTheInstallation(t *testing.T) {
	f := &fakeCluster{revision: 7}
	plan, err := newTestRunner(f.newCommand).Plan(context.Background(), "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)
	require.Equal(t, "Runs nullify selfhosted upgrade --kube-context=test --to=1.42.0 --backup-dir=backup --backup-recipient=cert.pem --apply --yes "+
		"on the installation with release nullify, namespace nullify, revision 7, version 1.41.0.", plan.Summary)
	want := upgradeArgs("1.42.0")
	want["kube_context"] = "test"
	require.Equal(t, want, plan.Args)
}

func TestPlanBindsTheContentOfLocalPaths(t *testing.T) {
	tests := []struct {
		name   string
		action string
		args   func(dir string) Args
		change func(t *testing.T, dir string)
	}{
		{name: "licence file content", action: "license_install",
			args:   func(dir string) Args { return Args{"file": filepath.Join(dir, "license.json")} },
			change: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "license.json"), "renewed") }},
		{name: "file in the backup folder", action: "rollback",
			args:   func(dir string) Args { return Args{"backup": filepath.Join(dir, "backup")} },
			change: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "backup", "db.dump"), "other") }},
		{name: "new file in the backup folder", action: "restore",
			args: func(dir string) Args {
				return Args{"from": filepath.Join(dir, "backup"), "secrets_key": filepath.Join(dir, "key.pem")}
			},
			change: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "backup", "extra"), "x") }},
		{name: "private key", action: "restore",
			args: func(dir string) Args {
				return Args{"from": filepath.Join(dir, "backup"), "secrets_key": filepath.Join(dir, "key.pem")}
			},
			change: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "key.pem"), "other key") }},
		{name: "recipient made after the plan", action: "backup_create",
			args: func(dir string) Args {
				return Args{"dir": filepath.Join(dir, "new"), "recipient": filepath.Join(dir, "missing.pem")}
			},
			change: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "missing.pem"), "cert") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "license.json"), "licence")
			write(t, filepath.Join(dir, "key.pem"), "key")
			require.NoError(t, os.Mkdir(filepath.Join(dir, "backup"), 0o700))
			write(t, filepath.Join(dir, "backup", "db.dump"), "dump")
			f := &fakeCluster{revision: 1}
			r := newTestRunner(f.newCommand)
			plan, err := r.Plan(context.Background(), tt.action, tt.args(dir))
			require.ErrorIs(t, err, nil)

			tt.change(t, dir)
			_, err = r.Apply(context.Background(), applyOf(plan))
			require.ErrorIs(t, err, ErrStalePlan)
			require.NotContains(t, f.calls, tt.action+" apply=true yes=true args=[]")
		})
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestPathDigest(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a"), "one")
	require.NoError(t, os.Symlink("a", filepath.Join(dir, "link")))

	absent, err := pathDigest(t.Context(), filepath.Join(dir, "none"))
	require.ErrorIs(t, err, nil)
	require.Equal(t, pathAbsent, absent)
	first, err := pathDigest(t.Context(), dir)
	require.ErrorIs(t, err, nil)
	require.Len(t, first, 64)

	write(t, filepath.Join(dir, "a"), "two")
	second, err := pathDigest(t.Context(), dir)
	require.ErrorIs(t, err, nil)
	require.NotEqual(t, first, second)

	require.NoError(t, os.Remove(filepath.Join(dir, "link")))
	require.NoError(t, os.Symlink("b", filepath.Join(dir, "link")))
	third, err := pathDigest(t.Context(), dir)
	require.ErrorIs(t, err, nil)
	require.NotEqual(t, second, third, "a link is bound by its target name, not followed")
}

func TestPathDigestOfABackup(t *testing.T) {
	tests := []struct {
		name   string
		file   string
		text   string
		equals bool
	}{
		{name: "other content of a listed file is for the command to refuse", file: "db.dump", text: "pmud", equals: true},
		{name: "another size of a listed file", file: "db.dump", text: "dump and more"},
		{name: "a changed list", file: backupChecksums, text: "5678  db.dump\n"},
		{name: "a file that the list does not have", file: "notes", text: "other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "db.dump"), "dump")
			write(t, filepath.Join(dir, "notes"), "notes")
			write(t, filepath.Join(dir, backupChecksums), "1234  db.dump\n")
			before, err := pathDigest(t.Context(), dir)
			require.NoError(t, err)

			write(t, filepath.Join(dir, tt.file), tt.text)

			after, err := pathDigest(t.Context(), dir)
			require.NoError(t, err)
			require.Equal(t, tt.equals, before == after)
		})
	}
}

func TestApplyKeepsThePlanWhenItsCheckDoesNotFinish(t *testing.T) {
	f := &fakeCluster{revision: 1}
	r := newTestRunner(f.newCommand)
	plan, err := r.Plan(t.Context(), "upgrade", upgradeArgs("1.42.0"))
	require.NoError(t, err)

	unreachable := errors.New("the cluster does not answer")
	f.failWith = unreachable
	_, err = r.Apply(t.Context(), applyOf(plan))
	require.ErrorContains(t, err, unreachable.Error())

	f.failWith = nil
	_, err = r.Apply(t.Context(), applyOf(plan))
	require.NoError(t, err)
	require.Contains(t, f.calls, "upgrade apply=true yes=true args=[]")
}

func TestApplyKeepsRunningAfterTheCallIsCancelled(t *testing.T) {
	f := &fakeCluster{revision: 1, block: make(chan struct{})}
	r := newTestRunner(f.newCommand)
	plan, err := r.Plan(context.Background(), "upgrade", upgradeArgs("1.42.0"))
	require.ErrorIs(t, err, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err := r.Apply(ctx, applyOf(plan))
	require.ErrorIs(t, err, nil)
	require.True(t, out.Running)
	require.Len(t, out.OperationID, 16)
	require.Contains(t, out.Text, "apply_status with operation_id "+out.OperationID)
	require.Contains(t, out.Text, "maintenance_status shows the journal")

	other, err := r.Plan(context.Background(), "maintenance_off", nil)
	require.ErrorIs(t, err, nil)
	_, err = r.Apply(context.Background(), applyOf(other))
	require.ErrorIs(t, err, ErrApplyRunning)

	require.Eventually(t, func() bool { return applyStatus(t, r, out.OperationID).Progress != "" }, 10*time.Second, 10*time.Millisecond)
	running := applyStatus(t, r, out.OperationID)
	require.Equal(t, stateRunning, running.State)
	require.Equal(t, "step backup: token=[REDACTED]\n", running.Progress)
	require.Nil(t, running.Result)
	require.NotNil(t, running.Journal, running.JournalError)
	require.Equal(t, "nullify selfhosted maintenance status --kube-context=test --output json", running.Journal.Command)
	require.Equal(t, "held", running.JournalState)
	require.Contains(t, running.JournalNote, "holds the maintenance lock")

	close(f.block)
	require.Eventually(t, func() bool { return applyStatus(t, r, "").State == stateSucceeded }, 10*time.Second, 10*time.Millisecond)
	done := applyStatus(t, r, "")
	require.Equal(t, out.OperationID, done.OperationID)
	require.NotNil(t, done.FinishedAt)
	require.JSONEq(t, `{"applied":"upgrade"}`, dataOf(t, *done.Result))
	require.ErrorIs(t, f.applyCtxErr, nil, "the cancel of the call does not reach the command")
}

func TestApplyReturnsTheResultOfAShortChange(t *testing.T) {
	f := &fakeCluster{revision: 1}
	r := newTestRunner(f.newCommand)
	plan, err := r.Plan(context.Background(), "maintenance_on", nil)
	require.ErrorIs(t, err, nil)

	out, err := r.Apply(context.Background(), applyOf(plan))
	require.ErrorIs(t, err, nil)
	require.False(t, out.Running)
	require.Equal(t, out.OperationID, applyStatus(t, r, out.OperationID).OperationID)
	require.JSONEq(t, `{"applied":"maintenance_on"}`, dataOf(t, out))
}

func TestApplyStatusOfAnUnknownOperation(t *testing.T) {
	f := &fakeCluster{}
	_, err := newTestRunner(f.newCommand).Read(context.Background(), "apply_status", Args{"operation_id": "0123"})
	require.ErrorIs(t, err, ErrUnknownOperation)
	_, err = newTestRunner(f.newCommand).Read(context.Background(), "apply_status", Args{"namespace": "x"})
	require.ErrorIs(t, err, ErrInvalidArgs, "a local action takes no target")
	require.Empty(t, f.calls)
}

func applyStatus(t *testing.T, r *Runner, id string) OperationStatus {
	t.Helper()
	args := Args{}
	if id != "" {
		args["operation_id"] = id
	}
	out, err := r.Read(context.Background(), "apply_status", args)
	require.ErrorIs(t, err, nil)
	var status OperationStatus
	require.NoError(t, json.Unmarshal(out.Result, &status))
	return status
}

func TestProbesNeedApproval(t *testing.T) {
	var probes []string
	for _, a := range Actions() {
		if a.CreatesObjects {
			probes = append(probes, a.Name)
			require.True(t, a.NeedsApproval(), a.Name)
			require.False(t, a.Write, a.Name)
		}
	}
	require.Equal(t, []string{"doctor", "health", "diagnose", "migrate_plan"}, probes)
}

func TestCleanKeepsHarmlessFields(t *testing.T) {
	require.JSONEq(t, `{"hasCredential":true,"secretName":"nullify-license","credential":"[REDACTED]"}`,
		clean(`{"hasCredential":true,"secretName":"nullify-license","credential":"private-canary"}`))
}

// newTestRunner returns a runner whose plans without kube_context use the
// context "test".
func newTestRunner(newCommand NewCommand) *Runner {
	r := NewRunner(newCommand)
	r.kubeContext = func(string) (string, error) { return "test", nil }
	return r
}

func TestPlanPinsTheKubeContext(t *testing.T) {
	tests := []struct {
		name        string
		args        Args
		kubeContext string
		wantApply   string
		wantErr     error
	}{
		{name: "argument", args: Args{"kube_context": "prod"}, kubeContext: "other",
			wantApply: "nullify selfhosted maintenance on --kube-context=prod --apply --yes"},
		{name: "profile or environment", args: Args{}, kubeContext: "from-profile",
			wantApply: "nullify selfhosted maintenance on --kube-context=from-profile --apply --yes"},
		{name: "none", args: Args{}, wantErr: ErrNoKubeContext},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeCluster{revision: 7}
			r := NewRunner(f.newCommand)
			r.kubeContext = func(string) (string, error) { return tt.kubeContext, nil }

			plan, err := r.Plan(context.Background(), "maintenance_on", tt.args)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantApply, plan.Apply)
		})
	}
}

func TestJournalState(t *testing.T) {
	tests := []struct {
		name      string
		result    string
		wantState string
		wantNote  string
	}{
		{name: "held", result: `{"data":{"journal":{"state":"held"}}}`, wantState: "held", wantNote: journalNotes["held"]},
		{name: "interrupted", result: `{"data":{"journal":{"state":"interrupted"}}}`, wantState: "interrupted", wantNote: journalNotes["interrupted"]},
		{name: "aborted", result: `{"data":{"journal":{"state":"aborted"}}}`, wantState: "aborted", wantNote: journalNotes["aborted"]},
		{name: "forced", result: `{"data":{"journal":{"state":"forced"}}}`, wantState: "forced", wantNote: journalNotes["forced"]},
		{name: "unknown state", result: `{"data":{"journal":{"state":"new"}}}`, wantState: "new"},
		{name: "no journal", result: `{"data":{}}`},
		{name: "not JSON", result: `x`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state, note := journalState(json.RawMessage(tt.result))
			require.Equal(t, tt.wantState, state)
			require.Equal(t, tt.wantNote, note)
		})
	}
}

func TestInstallPlanTakesItsFactsFromTheDryRun(t *testing.T) {
	f := &fakeCluster{}
	r := newTestRunner(f.newCommand)
	ctx := context.Background()
	dir := t.TempDir()
	license, values := filepath.Join(dir, "nullify-license.json"), filepath.Join(dir, "values.yaml")
	require.NoError(t, os.WriteFile(license, []byte("{}"), 0o600))
	require.NoError(t, os.WriteFile(values, []byte("platform: eks\n"), 0o600))
	args := Args{"license": license, "values": values}

	plan, err := r.Plan(ctx, "install", args)
	require.NoError(t, err)
	require.Equal(t, "Runs nullify selfhosted install --kube-context=test --license="+license+" --values="+values+" --apply --yes "+
		"on the installation with release nullify, namespace nullify, chartVersion 1.42.0, licenseId lic-9.", plan.Summary)
	require.Equal(t, []string{"install apply=false yes=false args=[]"}, f.calls, "the plan reads no status and runs one dry run")

	out, err := r.Apply(ctx, applyOf(plan))
	require.NoError(t, err)
	require.JSONEq(t, `{"applied":"install"}`, dataOf(t, out))
	require.Equal(t, "install apply=true yes=true args=[]", f.calls[len(f.calls)-1])

	plan, err = r.Plan(ctx, "install", args)
	require.NoError(t, err)
	f.installed = true
	_, err = r.Apply(ctx, applyOf(plan))
	require.ErrorIs(t, err, ErrCommandFailed, "an apply refuses a release that was installed after the plan")
	require.NotContains(t, f.calls[len(f.calls)-1], "apply=true")

	f.installed = false
	r = newTestRunner(func() *cobra.Command {
		cmd := f.newCommand()
		install, _, _ := cmd.Find([]string{"install"})
		install.RunE = func(cmd *cobra.Command, _ []string) error {
			writeEnvelope(cmd, true, "", `{"installed":true,"chartVersion":"1.42.0"}`, nil)
			return nil
		}
		return cmd
	})
	_, err = r.Plan(ctx, "install", args)
	require.ErrorIs(t, err, ErrNoFacts, "a dry run that does not say the release is absent gives no plan")
}
