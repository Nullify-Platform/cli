package operator

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const rotatedWorkloads = `{"items":[
{"kind":"Deployment","metadata":{"name":"nullify-api"},"spec":{"template":{"spec":{"volumes":[
  {"name":"job-token","secret":{"secretName":"nullify-generated","items":[{"key":"job-token-key","path":"key"}]}},
  {"name":"params","projected":{"sources":[{"secret":{"name":"nullify-generated","items":[{"key":"gitmirror-signing-key","path":"a"}]}}]}}]}}}},
{"kind":"Deployment","metadata":{"name":"nullify-pipelineworker"},"spec":{"template":{"spec":{"volumes":[
  {"secret":{"secretName":"nullify-generated","items":[{"key":"job-token-key","path":"key"}]}},
  {"secret":{"secretName":"nullify-generated","items":[{"key":"sandbox-guest-key","path":"key"}]}}]}}}},
{"kind":"Deployment","metadata":{"name":"nullify-grafana"},"spec":{"template":{"spec":{"containers":[
  {"env":[{"name":"P","valueFrom":{"secretKeyRef":{"name":"nullify-grafana","key":"admin-password"}}}]}]}}}},
{"kind":"Deployment","metadata":{"name":"nullify-other"},"spec":{"template":{"spec":{"volumes":[
  {"secret":{"secretName":"someone-else","items":[{"key":"job-token-key","path":"key"}]}}]}}}},
{"kind":"StatefulSet","metadata":{"name":"nullify-gitmirror-shard"},"spec":{"template":{"spec":{"volumes":[
  {"projected":{"sources":[{"secret":{"name":"nullify-generated","items":[{"key":"gitmirror-signing-key","path":"a"}]}}]}}]}}}}
]}`

func TestKeyReaders(t *testing.T) {
	const whole = `{"items":[{"kind":"Deployment","metadata":{"name":"all"},"spec":{"template":{"spec":{"volumes":[{"secret":{"secretName":"nullify-generated"}}]}}}},
{"kind":"Deployment","metadata":{"name":"env"},"spec":{"template":{"spec":{"containers":[{"envFrom":[{"secretRef":{"name":"nullify-generated"}}]}]}}}},
{"kind":"Deployment","metadata":{"name":"pull"},"spec":{"template":{"spec":{"imagePullSecrets":[{"name":"nullify-generated"}]}}}}]}`
	for _, tt := range []struct {
		name, workloads, secret, key string
		want                         []string
	}{
		{name: "Deployments that name the key", workloads: rotatedWorkloads, secret: "nullify-generated", key: "job-token-key", want: []string{"deployment/nullify-api", "deployment/nullify-pipelineworker"}},
		{name: "a StatefulSet too", workloads: rotatedWorkloads, secret: "nullify-generated", key: "gitmirror-signing-key", want: []string{"deployment/nullify-api", "statefulset/nullify-gitmirror-shard"}},
		{name: "an environment variable", workloads: rotatedWorkloads, secret: "nullify-grafana", key: "admin-password", want: []string{"deployment/nullify-grafana"}},
		{name: "a whole Secret", workloads: whole, secret: "nullify-generated", key: "job-token-key", want: []string{"deployment/all", "deployment/env"}},
		{name: "nobody", workloads: rotatedWorkloads, secret: "nullify-generated", key: "task-token-key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get deployments,statefulsets --selector app.kubernetes.io/instance=nullify*", out: tt.workloads}})

			readers, err := keyReaders(t.Context(), testKube(), tt.secret, tt.key)

			require.NoError(t, err)
			require.Equal(t, tt.want, readers)
		})
	}
}

func TestSecretWriter(t *testing.T) {
	for _, tt := range []struct{ name, metadata, want string }{
		{name: "secrets init", metadata: `{"labels":{"app.kubernetes.io/managed-by":"nullify-cli"}}`},
		{name: "a person", metadata: `{}`},
		{name: "an owner", metadata: `{"ownerReferences":[{"kind":"ExternalSecret","name":"keys"}]}`, want: "ExternalSecret keys"},
		{name: "External Secrets without an owner", metadata: `{"annotations":{"reconcile.external-secrets.io/data-hash":"a"}}`, want: "External Secrets Operator"},
		{name: "the CSI driver", metadata: `{"labels":{"secrets-store.csi.k8s.io/managed":"true"}}`, want: "the Secrets Store CSI driver"},
		{name: "Argo CD", metadata: `{"labels":{"argocd.argoproj.io/instance":"apps"}}`, want: "Argo CD (application apps)"},
		{name: "the chart of this release", metadata: `{"labels":{"app.kubernetes.io/managed-by":"Helm"},"annotations":{"meta.helm.sh/release-name":"nullify"}}`},
		{name: "another chart", metadata: `{"labels":{"app.kubernetes.io/managed-by":"Helm"},"annotations":{"meta.helm.sh/release-name":"keys"}}`, want: "Helm release keys"},
		{name: "another manager", metadata: `{"labels":{"app.kubernetes.io/managed-by":"vault"}}`, want: "vault"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var secret clusterSecret
			require.NoError(t, json.Unmarshal([]byte(`{"metadata":`+tt.metadata+`}`), &secret))

			require.Equal(t, tt.want, secret.writer("nullify"))
		})
	}
}

// recordPatches makes the fake kubectl keep the content of each patch file, and
// returns the path of the record.
func recordPatches(t *testing.T, calls string) string {
	t.Helper()
	tool := filepath.Join(filepath.Dir(calls), "kubectl")
	record := filepath.Join(filepath.Dir(calls), "patches")
	script := strings.Replace(string(mustRead(t, tool)), "\n", "\nlast=; for arg in \"$@\"; do if [[ \"$last\" == --patch-file ]]; then cat \"$arg\" >>\""+record+"\"; fi; last=\"$arg\"; done\n", 1)
	require.NoError(t, os.WriteFile(tool, []byte(script), 0o700))
	require.NoError(t, os.WriteFile(record, nil, 0o600))
	return record
}

func TestSecretsRotate(t *testing.T) {
	const (
		dex     = `{"identity":{"mode":"dex"},"observability":{"mode":"bundled"}}`
		data    = `"data":{"job-token-key":"b2xkLXZhbHVl","sandbox-guest-key":"b2xkLXZhbHVl","task-token-key":"b2xkLXZhbHVl","oidc-client-secret":"b2xkLXZhbHVl"}`
		secret  = `{"metadata":{"name":"nullify-generated"},` + data + `}`
		patch   = "patch secret nullify-generated"
		restart = "rollout restart deployment/nullify-pipelineworker"
		status  = "rollout status deployment/nullify-pipelineworker"
	)
	for _, tt := range []struct {
		name      string
		args      []string
		values    string
		responses []response
		wantErr   error
		wantText  []string
		wantOrder []string
		// wantOld says for each written value whether it is the old one.
		wantOld []bool
	}{
		{name: "the preview changes nothing", args: []string{"job-token-key"}, values: dex,
			wantText: []string{"key job-token-key of Secret nullify-generated", "deployment/nullify-api, deployment/nullify-pipelineworker", "the person signs in again", "Preview only: nothing changed"}},
		{name: "a new value and the restart of its readers", args: []string{"job-token-key", "--apply"}, values: dex, wantText: []string{"has a new value"}, wantOld: []bool{false},
			wantOrder: []string{patch, "rollout restart deployment/nullify-api deployment/nullify-pipelineworker", "rollout status deployment/nullify-api", status}},
		{name: "a reader that does not start gets the earlier value", args: []string{"sandbox-guest-key", "--apply"}, values: dex, wantErr: ErrCommand, wantOld: []bool{false, true},
			responses: []response{{match: "kubectl*rollout status*", exit: 1, stderr: "timed out"}},
			wantText:  []string{"Secret nullify-generated has its earlier keys again", "writing the earlier value again", "failed too", "secrets rotate sandbox-guest-key --apply again"},
			wantOrder: []string{patch, restart, status, patch, restart, status}},
		{name: "another run has the lock", args: []string{"sandbox-guest-key", "--apply"}, values: dex, wantErr: ErrMaintenanceLocked,
			responses: []response{{match: "kubectl*get lease*", out: leaseJSON(t, "other@laptop/run-0", time.Now())}}},
		{name: "a Secret that a secret store writes", args: []string{"job-token-key", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{"ExternalSecret keys manages Secret nullify-generated"},
			responses: []response{{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated","ownerReferences":[{"kind":"ExternalSecret","name":"keys"}]},` + data + `}`}}},
		{name: "a key that nobody reads", args: []string{"task-token-key", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{"a new value changes nothing"}},
		{name: "a key that the Secret does not have", args: []string{"gitmirror-signing-key", "--apply"}, values: dex, wantErr: ErrSecretIncomplete, wantText: []string{"secrets init --apply"}},
		{name: "a Secret of the operator", args: []string{"job-token-key", "--apply"}, values: `{"advanced":{"secrets":{"generatedSecret":"ours"}}}`, wantErr: ErrInvalidOption, wantText: []string{"Secret ours"}},
		{name: "the secret of an identity provider", args: []string{"oidc-client-secret", "--apply"}, values: `{"identity":{"mode":"oidc","clientSecretSecret":"idp"}}`, wantErr: ErrInvalidOption, wantText: []string{"Secret idp"}},
		{name: "no bundled Grafana", args: []string{"grafana-admin-password", "--apply"}, values: `{"observability":{"mode":"off"}}`, wantErr: ErrInvalidOption, wantText: []string{"no bundled Grafana"}},
		{name: "a key that encrypts stored data", args: []string{"wrapping-key-k1", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{encryptionKeysNote}},
		{name: "an unknown name", args: []string{"password", "--apply"}, values: dex, wantErr: ErrInvalidOption, wantText: []string{"sandbox-guest-key, task-token-key"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			holder := runHolder(t, "me@laptop/run-1")
			calls := fakeToolsWithInput(t, append(tt.responses,
				response{match: "helm*list*", out: installed},
				response{match: "helm*history*", out: `[{"revision":1,"status":"deployed"}]`},
				response{match: "helm*get values*", out: tt.values},
				response{match: "helm*status*", out: `{"version":1,"info":{"status":"deployed"}}`},
				response{match: "kubectl*get deployments,statefulsets*", out: rotatedWorkloads},
				response{match: "kubectl*get secret nullify-generated*", out: secret},
				response{match: "kubectl*get lease*", next: leaseJSON(t, holder, time.Now())},
			))
			patches := recordPatches(t, calls)

			stdout, stderr, err := runSelfhosted(t, Options{}, append([]string{"secrets", "rotate", "--kube-context", "prod", "--output", "text"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			text := stdout + stderr + fmt.Sprint(err)
			for _, want := range tt.wantText {
				require.Contains(t, text, want)
			}
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.wantOrder, regexp.MustCompile(`patch secret nullify-generated|rollout restart .*|rollout status \S+`).FindAllString(log, -1))
			require.Equal(t, min(len(tt.wantOld), 1), strings.Count(log, "delete lease nullify-maintenance"))

			var old []bool
			for _, written := range regexp.MustCompile(`-key":"([^"]+)"`).FindAllStringSubmatch(string(mustRead(t, patches)), -1) {
				value, err := base64.StdEncoding.DecodeString(written[1])
				require.NoError(t, err)
				require.NotContains(t, text, string(value))
				old = append(old, string(value) == "old-value")
			}
			require.Equal(t, tt.wantOld, old)
		})
	}
}

// TestInterruptedRotationWritesTheEarlierValue sends a signal while the command
// waits for a workload.
func TestInterruptedRotationWritesTheEarlierValue(t *testing.T) {
	testHome(t)
	holder := runHolder(t, "me@laptop/run-1")
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*list*", out: installed},
		{match: "helm*history*", out: `[{"revision":1,"status":"deployed"}]`},
		{match: "helm*get values*", out: "{}"},
		{match: "helm*status*", out: `{"version":1,"info":{"status":"deployed"}}`},
		{match: "kubectl*get deployments,statefulsets*", out: rotatedWorkloads},
		{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated"},"data":{"sandbox-guest-key":"b2xkLXZhbHVl"}}`},
		{match: "kubectl*get lease*", next: leaseJSON(t, holder, time.Now())},
	})
	patches := recordPatches(t, calls)
	tool, waiting := filepath.Join(filepath.Dir(calls), "kubectl"), filepath.Join(filepath.Dir(calls), "waiting")
	wait := "\nif [[ \"$*\" == *\"rollout status\"* && ! -e \"" + waiting + "\" ]]; then touch \"" + waiting + "\"; exec sleep 60; fi\n"
	require.NoError(t, os.WriteFile(tool, []byte(strings.Replace(string(mustRead(t, tool)), "\n", wait, 1)), 0o700))
	signals := make(chan os.Signal, 1)
	replaceSignals(t, signals)
	go func() {
		for {
			if _, err := os.Stat(waiting); err == nil {
				signals <- os.Interrupt
				return
			}
			select {
			case <-t.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()

	_, stderr, err := runSelfhosted(t, Options{}, "secrets", "rotate", "sandbox-guest-key", "--apply", "--kube-context", "prod")

	require.ErrorIs(t, err, ErrInterrupted)
	require.ErrorContains(t, err, "has its earlier keys again. The workloads run with it")
	require.Contains(t, stderr, "maintenance unlock --force")
	require.Contains(t, string(mustRead(t, patches)), `{"data":{"sandbox-guest-key":"b2xkLXZhbHVl"}}`)
	require.Len(t, callsWith(t, calls, "delete lease nullify-maintenance"), 1)
}

// TestUndoRotationThatCannotWrite keeps the new value and says what to do.
func TestUndoRotationThatCannotWrite(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*patch secret*", exit: 1, stderr: "forbidden"}})
	r, err := findRotation("job-token-key")
	require.NoError(t, err)
	snapshots := []secretSnapshot{{name: "nullify-generated", found: true, data: map[string][]byte{"job-token-key": []byte("old-value")}, keys: []string{"job-token-key"}}}

	err = undoRotation(t.Context(), testKube(), r, snapshots, []string{"deployment/nullify-api"}, ErrInterrupted)

	require.ErrorIs(t, err, ErrInterrupted)
	require.ErrorContains(t, err, "the new keys stay in Secret nullify-generated")
	require.ErrorContains(t, err, "run nullify selfhosted secrets rotate job-token-key --apply again")
}

// TestRotationsMakeTheKeysOfSecretsInit compares the new values with the ones
// that secrets init makes for the same keys.
func TestRotationsMakeTheKeysOfSecretsInit(t *testing.T) {
	lengths := map[string]int{"gitmirror-signing-key": 64, "admin-password": 32}
	for _, k := range generatedKeys {
		lengths[k.key] = k.length
	}
	for _, r := range rotations() {
		t.Run(r.name, func(t *testing.T) {
			made, err := r.group.make(nil)
			require.NoError(t, err)
			require.Len(t, made[r.key], lengths[r.key])
			require.NotContains(t, encryptionKeys, r.key)
		})
	}
}
