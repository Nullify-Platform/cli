package operator

import (
	"cmp"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestConfigSetHoldsTheRelease changes one value. helm upgrade
// fails when it runs.
func TestConfigSetHoldsTheRelease(t *testing.T) {
	const (
		holder    = "me@host/run-1"
		workloads = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1}}]}`
		manifest  = `kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n---\nkind: Deployment\nmetadata: {name: nullify-api}\n`
		before    = `{"version":3,"info":{"status":"deployed"}}`
		after     = `{"version":4,"info":{"status":"deployed"}}`
	)
	setForTest(t, &leaseHeartbeat, 100*time.Millisecond)
	interrupt := []os.Signal{os.Interrupt}
	free, mine, other := "", leaseJSON(t, holder, time.Now()), leaseJSON(t, "other@laptop/run-0", time.Now())
	for _, tt := range []struct {
		name          string
		lease, held   string
		then          string
		status, next  string
		signalAt      string
		signals       []os.Signal
		wantErr       error
		want          string
		wantUpgrades  int
		wantRollbacks int
		wantFreed     int
		notWant       string
	}{
		{name: "another run holds the lock", lease: other, held: other, status: before, signalAt: "no such text", wantErr: ErrMaintenanceLocked, want: "other@laptop/run-0"},
		{name: "another run changed the release", lease: free, held: mine, status: after, signalAt: "no such text", wantErr: ErrReleaseChanged, want: "went from revision 3 to 4 while this command read it. Run the same command again. Nothing changed", wantFreed: 1},
		{name: "a signal before helm upgrade", lease: free, held: mine, status: before, signalAt: "step preflight", signals: interrupt, wantErr: ErrInterrupted, want: "interrupted by a signal", wantFreed: 1},
		{name: "a signal after helm upgrade started", lease: free, held: mine, status: before, next: after, signalAt: "step preflight", signals: interrupt, wantErr: ErrRolledBack, want: "interrupted by a signal", wantRollbacks: 1, wantFreed: 1},
		{name: "a signal in the rollback", lease: free, held: mine, status: before, next: after, signalAt: "rolling release nullify back to revision 3", signals: interrupt, wantErr: ErrInterrupted, want: "the rollback to revision 3 also failed", wantFreed: 1},
		{name: "another run takes the lock in the rollback", lease: free, held: mine, then: other, status: before, next: after, signalAt: "rolling release nullify back to revision 3", wantErr: ErrLeaseLost, want: "this one stopped, and did not complete a rollback", notWant: "unlock --force"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			runHolder(t, holder)
			signals := make(chan os.Signal, 1)
			replaceSignals(t, signals)
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get lease*", out: tt.lease, next: tt.held},
				{match: "helm*status nullify --output json", out: tt.status, next: tt.next},
				{match: "kubectl*replace --field-manager=nullify-maintenance*"},
				{match: "helm*upgrade nullify *--timeout*", exit: 1, stderr: "timed out"},
				{match: "helm*rollback nullify 3*", out: "Rollback was a success"},
				{match: "kubectl*-jobs get deployment,statefulset,daemonset *", out: `{"items":[]}`},
				{match: "kubectl*get deployment,statefulset,daemonset *", out: workloads},
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: `{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}`},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*--dry-run=client*", out: `{"manifest":"` + manifest + `","chart":{"metadata":{"version":"1.2.0"},"values":{"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"}}}}`},
				{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n---\nkind: Deployment\nmetadata: {name: nullify-api}\n"},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
				{match: "kubectl*get secret*"},
				{match: "kubectl*get configmap nullify-maintenance*"},
				{match: "kubectl*get *", out: `{"items":[]}`},
			})
			root, _ := commandRoot(t, "--kube-context", "prod", "config", "set", "--chart", "/chart", "--apply", "--yes", "domain=b.example")
			root.SetErr(&stopWriter{text: tt.signalAt, cancel: func() {
				require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "out.0"), []byte(cmp.Or(tt.then, tt.held)), 0o600))
				for _, signal := range tt.signals {
					signals <- signal
				}
				time.Sleep(500 * time.Millisecond)
			}})

			err := root.Execute()

			require.ErrorIs(t, err, tt.wantErr)
			require.ErrorContains(t, err, tt.want)
			require.NotContains(t, err.Error(), cmp.Or(tt.notWant, "no such text"))
			require.Len(t, callsWith(t, calls, "helm --kube-context prod --namespace nullify rollback nullify 3"), tt.wantRollbacks)
			require.Len(t, callsWith(t, calls, "delete lease nullify-maintenance"), tt.wantFreed)
		})
	}
}
