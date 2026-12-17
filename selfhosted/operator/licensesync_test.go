package operator

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckLicenseSync(t *testing.T) {
	tests := []struct {
		name       string
		annotation string
		want       []checkResult
	}{
		{name: "no sync"},
		{name: "current", annotation: `{"at":"2026-12-17T01:00:00Z","result":"current"}`,
			want: []checkResult{{check: "licence sync", status: statusPass, detail: "current at 2026-12-17T01:00:00Z"}}},
		{name: "current, with a step", annotation: `{"at":"2026-12-17T01:00:00Z","result":"current","next":"install the licence file that Nullify sent"}`,
			want: []checkResult{{check: "licence sync", status: statusWarn, detail: "current at 2026-12-17T01:00:00Z. The next sync updates this result", fix: "install the licence file that Nullify sent"}}},
		{name: "refused", annotation: `{"at":"2026-12-17T01:00:00Z","result":"credential_refused","message":"401","next":"install it"}`,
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
			fakeTools(t, []response{{match: "kubectl*get secret nullify-license*", out: string(secret)}})
			values := &chartValues{}
			values.License.ExistingSecret = "nullify-license"
			r := &report{out: io.Discard}

			checkLicenseSync(t.Context(), testKube(), values, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}
