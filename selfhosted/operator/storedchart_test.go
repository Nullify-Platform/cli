package operator

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// storedRelease is a helm release Secret with a chart of files.
func storedRelease(t *testing.T, metadata string, files map[string]string) string {
	t.Helper()
	type file struct {
		Name string `json:"name"`
		Data []byte `json:"data"`
	}
	var list []file
	for name, data := range files {
		list = append(list, file{Name: name, Data: []byte(data)})
	}
	raw, err := json.Marshal(map[string]any{"chart": map[string]any{
		"metadata":  json.RawMessage(metadata),
		"values":    json.RawMessage(`{"replicas":1000000}`),
		"schema":    []byte(`{"type":"object"}`),
		"templates": []file{{Name: "templates/a/b.yaml", Data: []byte("kind: Service\n")}},
		"files":     list,
	}})
	require.NoError(t, err)
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	_, err = w.Write(raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	secret, err := json.Marshal(map[string]any{"data": map[string][]byte{"release": []byte(base64.StdEncoding.EncodeToString(compressed.Bytes()))}})
	require.NoError(t, err)
	return string(secret)
}

const storedMetadata = `{"apiVersion":"v2","name":"nullify","version":"1.2.0"}`

func TestStoredChart(t *testing.T) {
	tests := []struct {
		name, secret string
		wantErr      string
	}{
		{name: "the chart of the installed revision", secret: storedRelease(t, storedMetadata, map[string]string{"scripts/lib.sh": "true"})},
		{name: "no Secret", wantErr: "sh.helm.release.v1.nullify.v3 does not exist"},
		{name: "a Secret that is not a release", secret: `{"data":{"release":"eA=="}}`, wantErr: "no usable chart"},
		{name: "a chart with subcharts", secret: storedRelease(t, `{"name":"nullify","dependencies":[{"name":"x"}]}`, nil), wantErr: "has subcharts"},
		{name: "a file outside the chart", secret: storedRelease(t, storedMetadata, map[string]string{"../x": "true"}), wantErr: "escapes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*get metadata*", out: `{"version":"1.2.0","revision":3}`},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v3*", out: tt.secret},
			})

			chart, cleanup, err := storedChart(t.Context(), testKube())

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			for file, want := range map[string]string{
				"Chart.yaml": storedMetadata, "values.yaml": `{"replicas":1000000}`, "values.schema.json": `{"type":"object"}`,
				"templates/a/b.yaml": "kind: Service\n", "scripts/lib.sh": "true",
			} {
				got, err := os.ReadFile(filepath.Join(chart.ref, file))
				require.NoError(t, err)
				require.Equal(t, want, string(got))
			}
			cleanup()
			require.NoDirExists(t, chart.ref)
		})
	}
}

// TestRecoveryCommandsNeedNoOptionalFlag runs the commands of an emergency as
// the documentation writes them. They must find the chart without --chart,
// without a licence file and without a network.
func TestRecoveryCommandsNeedNoOptionalFlag(t *testing.T) {
	testHome(t)
	backup, key := backupFixture(t)
	secret := storedRelease(t, storedMetadata, map[string]string{"scripts/uninstall-purge.sh": `echo "purged $1 in $2"`})
	for _, args := range [][]string{
		{"uninstall", "--purge"},
		{"uninstall", "--purge", "--confirm-release", "nullify", "--apply"},
		{"restore", "--stamp", "20261217T030000Z"},
		{"restore", "--from", backup, "--secrets-key", key},
		{"restore", "--from", backup, "--secrets-key", key, "--confirm-release", "nullify", "--apply"},
		{"backup", "create", "--dir", filepath.Join(t.TempDir(), "b"), "--recipient", "cert.pem", "--apply"},
		{"migrate", "status"},
	} {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get metadata*", out: `{"chart":"nullify","version":"99.0.0","revision":3,"status":"deployed"}`},
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v3*", out: secret},
			})

			out, _, err := runSelfhosted(t, Options{}, append(args, "--kube-context", "c")...)

			require.NotErrorIs(t, err, ErrNoChart)
			require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "get secret sh.helm.release.v1.nullify.v3")
			if args[0] == "uninstall" && args[len(args)-1] == "--apply" {
				require.NoError(t, err)
				require.Contains(t, out, "purged nullify in nullify")
			}
		})
	}
}
