package operator

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckLicenseSync(t *testing.T) {
	const current = `{"at":"2026-12-17T01:00:00Z","result":"current"}`
	tests := []struct {
		name       string
		existing   string
		billing    string
		annotation string
		want       []checkResult
	}{
		{name: "no sync yet", billing: "local"},
		{name: "current", billing: "local", annotation: current,
			want: []checkResult{{check: "licence sync", status: statusPass, detail: "current at 2026-12-17T01:00:00Z"}}},
		{name: "sync on, the CLI names the Secret of the release", existing: "nullify-license", billing: "remote", annotation: current,
			want: []checkResult{{check: "licence sync", status: statusPass, detail: "current at 2026-12-17T01:00:00Z"}}},
		{name: "sync off, the operator names another Secret", existing: "customer-licence", billing: "local", annotation: current},
		{name: "sync off, offline billing", existing: "nullify-license", billing: "offline", annotation: current},
		{name: "current, with a step", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"current","next":"install the licence file that Nullify sent"}`,
			want: []checkResult{{check: "licence sync", status: statusWarn, detail: "current at 2026-12-17T01:00:00Z. The next sync updates this result", fix: "install the licence file that Nullify sent"}}},
		{name: "refused", billing: "local", annotation: `{"at":"2026-12-17T01:00:00Z","result":"credential_refused","message":"401","next":"install it"}`,
			want: []checkResult{{check: "licence sync", status: statusWarn, detail: "credential refused at 2026-12-17T01:00:00Z: 401. The next sync updates this result", fix: "install it"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			annotations := map[string]string{}
			if tt.annotation != "" {
				annotations[licenseSyncAnnotation] = tt.annotation
			}
			secret, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": annotations}})
			require.NoError(t, err)
			fakeTools(t, []response{{match: "kubectl*get secret *", out: string(secret)}})
			values := &chartValues{}
			values.License.ExistingSecret = tt.existing
			values.facts.BillingMode = tt.billing
			r := &report{out: io.Discard}

			checkLicenseSync(t.Context(), testKube(), values, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}
