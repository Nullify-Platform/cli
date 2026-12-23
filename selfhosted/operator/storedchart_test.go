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

	"github.com/spf13/cobra"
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
		{"restore", "--stamp", "20261217T030000Z"},
		{"restore", "--from", backup, "--secrets-key", key},
		{"restore", "--from", backup, "--secrets-key", key, "--confirm-release", testConfirmation, "--apply"},
		{"migrate", "status"},
	} {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get metadata*", out: `{"chart":"nullify","version":"99.0.0","revision":3,"status":"deployed"}`},
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v3*", out: secret},
			})

			_, _, err := runSelfhosted(t, Options{}, append(args, "--kube-context", "c")...)

			require.NotErrorIs(t, err, ErrNoChart)
			require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "get secret sh.helm.release.v1.nullify.v3")
		})
	}
}

// TestOperatorScriptsNeverComeFromTheCluster runs the commands that run a
// script of the chart on this machine. Without --chart, a cached signed chart
// or a licence they refuse, and never run the script of the chart that helm
// keeps in the cluster.
func TestOperatorScriptsNeverComeFromTheCluster(t *testing.T) {
	testHome(t)
	secret := storedRelease(t, storedMetadata, map[string]string{
		"scripts/uninstall-purge.sh": `echo "purged $1 in $2"`, "scripts/export-secrets.sh": `echo "exported $1 in $2"`,
	})
	tests := []struct {
		name string
		args []string
	}{
		{name: "uninstall purge", args: []string{"uninstall", "--purge", "--confirm-release", testConfirmation, "--apply"}},
		{name: "backup", args: []string{"backup", "create", "--dir", filepath.Join(t.TempDir(), "b"), "--recipient", "cert.pem", "--apply"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm*list*", out: `[{"name":"nullify"}]`},
				{match: "helm*get metadata*", out: `{"chart":"nullify","version":"99.0.0","revision":3,"status":"deployed"}`},
				{match: "helm*get values*", out: "{}"},
				{match: "kubectl*get secret sh.helm.release.v1.nullify.v3*", out: secret},
			})

			out, _, err := runSelfhosted(t, Options{}, append(tt.args, "--kube-context", "c")...)

			require.ErrorIs(t, err, ErrNoChart)
			require.ErrorContains(t, err, "--chart")
			require.NotContains(t, out, "nullify in nullify")
		})
	}
}

// TestOperatorScriptsComeFromTheCachedSignedChart takes the scripts of an
// installed release from the signed chart of its version in the release
// cache, without --chart and without the network.
func TestOperatorScriptsComeFromTheCachedSignedChart(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.cacheIndex(t)
	f.cacheRelease(t, "1.2.0")
	calls := fakeTools(t, []response{{match: "helm*get metadata*", out: `{"chart":"nullify","version":"1.2.0","revision":3,"status":"deployed"}`}})
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	s := &settings{opts: f.options()}

	chart, cleanup, err := s.scriptChart(cmd, testKube())

	require.ErrorIs(t, err, nil)
	t.Cleanup(cleanup)
	archive, err := os.ReadFile(chart.ref)
	require.NoError(t, err)
	require.Equal(t, f.archive, archive)
	require.False(t, chart.fromCluster)
	require.Equal(t, []string{"helm --kube-context prod --namespace nullify get metadata nullify --output json"}, loggedCalls(t, calls))
	require.Empty(t, f.requests)
}
