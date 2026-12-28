package selfhostedtools_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/selfhostedtools"
	"github.com/nullify-platform/cli/selfhosted/operator"
)

// fakeKubeTool stands in for helm and kubectl. It logs each call and prints
// the file of the first pattern of $FAKE_DIR/responses that matches the call.
// A call that matches no pattern prints nothing and succeeds.
const fakeKubeTool = `#!/usr/bin/env bash
call="$(basename "$0") $*"
printf '%s\n' "$call" >>"$FAKE_DIR/calls.log"
cat >/dev/null
while IFS=$'\t' read -r pattern file; do
  if [[ "$call" == $pattern ]]; then
    cat "$FAKE_DIR/$file"
    exit 0
  fi
done <"$FAKE_DIR/responses"
`

// fakeCluster is a release "nullify" in namespace "nullify" behind fake
// helm and kubectl commands.
type fakeCluster struct {
	dir string
}

func newFakeCluster(t *testing.T) *fakeCluster {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake helm and kubectl are bash scripts")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, name := range []string{"NULLIFY_SELFHOSTED_INSTALL", "K8S_CONTEXT", "K8S_NAMESPACE", "K8S_RELEASE"} {
		t.Setenv(name, "")
	}

	f := &fakeCluster{dir: t.TempDir()}
	for _, tool := range []string{"helm", "kubectl"} {
		require.NoError(t, os.WriteFile(filepath.Join(f.dir, tool), []byte(fakeKubeTool), 0o700))
	}
	t.Setenv("FAKE_DIR", f.dir)
	t.Setenv("PATH", f.dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	installed := `[{"name":"nullify","namespace":"nullify","revision":"7","status":"deployed","chart":"nullify-1.41.0","app_version":"1.41.0"}]`
	f.respond(t, map[string]string{
		"helm * list *":       installed,
		"helm * status *":     `{"name":"nullify","info":{"status":"deployed"},"version":7}`,
		"helm * get values *": `{}`,
		"kubectl * get deployment --selector * -o json": `{"items":[]}`,
		"kubectl * get configmap nullify-operator *":    `{"data":{"facts.json":"{\"version\":\"1.41.0\",\"factsSchema\":3,\"migrationKey\":\"m-0042\"}"}}`,
		"kubectl * get secret nullify-generated *":      secretJSON(map[string]string{"install-id": "install-a"}),
	})
	f.setRevision(t, 7)
	return f
}

// respond adds call patterns and their outputs.
func (f *fakeCluster) respond(t *testing.T, responses map[string]string) {
	t.Helper()
	table, err := os.OpenFile(filepath.Join(f.dir, "responses"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	defer func() { require.NoError(t, table.Close()) }()
	for pattern, out := range responses {
		file := fmt.Sprintf("out.%x", len(pattern)*7919+len(out))
		require.NoError(t, os.WriteFile(filepath.Join(f.dir, file), []byte(out), 0o600))
		_, err := fmt.Fprintf(table, "%s\t%s\n", pattern, file)
		require.NoError(t, err)
	}
}

// setRevision changes the helm revision of the release.
func (f *fakeCluster) setRevision(t *testing.T, revision int) {
	t.Helper()
	const pattern = "helm * get metadata nullify *"
	data, _ := os.ReadFile(filepath.Join(f.dir, "responses"))
	if !strings.Contains(string(data), pattern) {
		require.NoError(t, os.WriteFile(filepath.Join(f.dir, "responses"), append([]byte(pattern+"\tmetadata\n"), data...), 0o600))
	}
	metadata := fmt.Sprintf(`{"name":"nullify","chart":"nullify","version":"1.41.0","appVersion":"1.41.0","revision":%d,"status":"deployed"}`, revision)
	require.NoError(t, os.WriteFile(filepath.Join(f.dir, "metadata"), []byte(metadata), 0o600))
}

// calls returns the helm and kubectl calls since the last call of calls.
func (f *fakeCluster) calls(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(f.dir, "calls.log")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	require.NoError(t, os.Remove(path))
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func secretJSON(data map[string]string) string {
	encoded := map[string]string{}
	for k, v := range data {
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	raw, _ := json.Marshal(map[string]any{"data": encoded})
	return string(raw)
}

// licenceFile writes a licence bundle for install-a and returns its path.
func licenceFile(t *testing.T) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"license_id": "lic-9", "customer": "Example", "install_id": "install-a", "plan": "enterprise",
		"expires_at": time.Now().AddDate(1, 0, 0).UTC().Format(time.RFC3339)})
	require.NoError(t, err)
	doc := map[string]string{"format": "nullify-license/v1", "key_id": "test", "payload": base64.RawURLEncoding.EncodeToString(payload), "signature": "c2ln"}
	raw, err := json.Marshal(map[string]any{"license": doc, "credential": "install-credential"})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), operator.LicenseFileName)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

// acceptingAuthority accepts every licence.
type acceptingAuthority struct{ requests int }

func (a *acceptingAuthority) Verify(_ context.Context, req operator.LicenseRequest) (operator.LicenseSummary, error) {
	a.requests++
	return operator.LicenseSummary{ID: "lic-9", Customer: "Example", Plan: "enterprise", InstallID: req.InstallID, ExpiresAt: time.Now().AddDate(1, 0, 0)}, nil
}

func isWrite(call string) bool {
	for _, verb := range []string{" create ", " replace ", " apply ", " patch ", " delete ", " scale ", " upgrade ", " install ", " rollback "} {
		if strings.Contains(call, verb) {
			return true
		}
	}
	return false
}

func writes(calls []string) []string {
	var w []string
	for _, c := range calls {
		if isWrite(c) {
			w = append(w, c)
		}
	}
	return w
}

// TestStatusPlanApplyThroughTheOperator runs status, then the plan and the
// apply of license_install through the runner against the real operator
// commands, with fake helm and kubectl.
func TestStatusPlanApplyThroughTheOperator(t *testing.T) {
	cluster := newFakeCluster(t)
	authority := &acceptingAuthority{}
	newCommand := func() *cobra.Command {
		return operator.New(operator.Options{Use: "selfhosted", License: authority})
	}
	r := selfhostedtools.NewRunner(newCommand)
	ctx := context.Background()
	file := licenceFile(t)
	target := selfhostedtools.Args{"kube_context": "prod"}

	status, err := r.Read(ctx, "status", target)
	require.NoError(t, err)
	var envelope struct {
		Schema string                `json:"schema"`
		OK     bool                  `json:"ok"`
		Data   operator.StatusResult `json:"data"`
	}
	require.NoError(t, json.Unmarshal(status.Result, &envelope), status.Result)
	require.Equal(t, selfhostedtools.EnvelopeSchema, envelope.Schema)
	require.True(t, envelope.OK)
	require.Equal(t, "nullify", envelope.Data.Release)
	require.Equal(t, 7, envelope.Data.Revision)
	require.Equal(t, "1.41.0", envelope.Data.Version)
	require.Equal(t, "m-0042", envelope.Data.MigrationVersion)
	require.Empty(t, envelope.Data.LicenseID, "the fake cluster has no licence Secret, an optional fact")
	require.Empty(t, writes(cluster.calls(t)))

	args := selfhostedtools.Args{"kube_context": "prod", "file": file}
	plan, err := r.Plan(ctx, "license_install", args)
	require.NoError(t, err)
	require.Equal(t, "nullify selfhosted license install --kube-context=prod "+file+" --apply --yes", plan.Apply)
	var preview struct {
		OK   bool `json:"ok"`
		Data struct {
			Apply  bool   `json:"apply"`
			Secret string `json:"secretName"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(plan.Preview.Result, &preview), plan.Preview.Result)
	require.True(t, preview.OK)
	require.False(t, preview.Data.Apply)
	require.Equal(t, "nullify-license", preview.Data.Secret)
	require.Empty(t, writes(cluster.calls(t)), "a plan changes nothing")
	require.Zero(t, authority.requests, "a plan does not verify the licence in the cluster")

	cluster.setRevision(t, 8)
	_, err = r.Apply(ctx, selfhostedtools.ApplyRequest{PlanID: plan.ID, Action: plan.Action, Args: plan.Args, Confirm: true})
	require.ErrorIs(t, err, selfhostedtools.ErrStalePlan)
	require.Empty(t, writes(cluster.calls(t)), "a stale plan changes nothing")

	plan, err = r.Plan(ctx, "license_install", args)
	require.NoError(t, err)
	out, err := r.Apply(ctx, selfhostedtools.ApplyRequest{PlanID: plan.ID, Action: plan.Action, Args: plan.Args, Confirm: true})
	require.NoError(t, err)
	require.Contains(t, out.Command, "license install --kube-context=prod "+file+" --apply --yes --output json")
	require.Equal(t, 1, authority.requests)
	require.Equal(t, []string{"kubectl --context prod --namespace nullify create -f -"}, writes(cluster.calls(t)))
}

// TestActionsMatchTheOperatorCommands checks that each action names a real
// command of the operator and flags that the command has, and that each
// write action has --apply and the global --yes and --output.
func TestActionsMatchTheOperatorCommands(t *testing.T) {
	group := operator.New(operator.Options{Use: "selfhosted"})
	for _, a := range selfhostedtools.Actions() {
		if a.Local {
			require.Empty(t, a.Command, a.Name)
			continue
		}
		cmd, rest, err := group.Find(a.Command)
		require.NoError(t, err, a.Name)
		require.Empty(t, rest, a.Name)
		require.Equal(t, a.Command[len(a.Command)-1], cmd.Name(), a.Name)

		flags := append([]string{"--output", "--yes"}, flagNames(a)...)
		if a.Write {
			flags = append(flags, "--apply")
		}
		for _, flag := range flags {
			require.NotNil(t, cmd.Flag(strings.TrimPrefix(flag, "--")), "%s: %s has no %s", a.Name, cmd.CommandPath(), flag)
		}
	}
}

func flagNames(a selfhostedtools.Action) []string {
	var names []string
	for _, p := range a.AllParams() {
		if p.Flag != "" {
			names = append(names, p.Flag)
		}
	}
	return names
}
