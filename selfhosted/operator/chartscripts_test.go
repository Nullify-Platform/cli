package operator

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalChartScripts(t *testing.T) {
	const export = "nullify/scripts/export-secrets.sh"
	for _, tt := range []struct {
		name    string
		extra   tar.Header
		wantErr bool
	}{
		{"allowlisted scripts only", tar.Header{Name: "nullify/scripts/extra.sh"}, false},
		{"ignore unrelated paths", tar.Header{Name: "nullify/scripts/../../extra.sh"}, false},
		{"duplicate", tar.Header{Name: export}, true},
		{"symbolic link", tar.Header{Name: "nullify/scripts/uninstall-purge.sh", Typeflag: tar.TypeSymlink, Linkname: "elsewhere"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "nullify-0.1.0.tgz")
			f, err := os.Create(archive)
			require.NoError(t, err)
			compressed := gzip.NewWriter(f)
			w := tar.NewWriter(compressed)
			for _, name := range []string{export, "nullify/scripts/lib.sh"} {
				require.NoError(t, w.WriteHeader(&tar.Header{Name: name, Size: 2}))
				_, err := w.Write([]byte("ok"))
				require.NoError(t, err)
			}
			require.NoError(t, w.WriteHeader(&tt.extra))
			require.NoError(t, w.Close())
			require.NoError(t, compressed.Close())
			require.NoError(t, f.Close())

			dir, cleanup, err := chartScripts(t.Context(), nil, chartSource{ref: archive})
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			defer cleanup()
			for _, name := range []string{"export-secrets.sh", "lib.sh"} {
				got, err := os.ReadFile(filepath.Join(dir, "scripts", name))
				require.NoError(t, err)
				require.Equal(t, "ok", string(got))
			}
			require.NoFileExists(t, filepath.Join(dir, "scripts", "extra.sh"))
			require.NoFileExists(t, filepath.Join(dir, "extra.sh"))
		})
	}
}

func TestSelectHelmCluster(t *testing.T) {
	env := []string{"HELM_KUBEAPISERVER=https://other", "HELM_KUBEINSECURE_SKIP_TLS_VERIFY=true", "HELM_KUBECONTEXT=other", "HELM_NAMESPACE=other", "KUBECONFIG=/selected", "HELM_REGISTRY_CONFIG=/registry"}
	require.ElementsMatch(t, []string{"KUBECONFIG=/selected", "HELM_REGISTRY_CONFIG=/registry"}, mergeEnvironment(env, nil))
	require.ElementsMatch(t, []string{"KUBECONFIG=/temp", "HELM_REGISTRY_CONFIG=/registry", "HELM_KUBECONTEXT=prod"}, mergeEnvironment(env, map[string]string{"KUBECONFIG": "/temp", "HELM_KUBECONTEXT": "prod"}))
}

func TestToolsGetNoCredentials(t *testing.T) {
	env := []string{"NULLIFY_TOKEN=secret", "GITHUB_TOKEN=secret", "nullify_token=secret", "KUBECONFIG=/selected"}
	require.Equal(t, []string{"KUBECONFIG=/selected"}, mergeEnvironment(env, nil))
}

func TestHelmSubprocessUsesSelectedCluster(t *testing.T) {
	dir := t.TempDir()
	const helm = `#!/bin/sh
printf '%s|%s|%s|%s|%s|%s' "$HELM_KUBEAPISERVER" "$HELM_KUBECONTEXT" "$HELM_NAMESPACE" "$KUBECONFIG" "$HELM_REGISTRY_CONFIG" "$*"
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "helm"), []byte(helm), 0o700))
	t.Setenv("PATH", dir)
	t.Setenv("HELM_KUBEAPISERVER", "https://other")
	t.Setenv("HELM_KUBECONTEXT", "other")
	t.Setenv("HELM_NAMESPACE", "other")
	t.Setenv("KUBECONFIG", "/selected")
	t.Setenv("HELM_REGISTRY_CONFIG", "/registry")

	client := &kube{context: "target", namespace: "install"}
	got, err := client.helm(t.Context(), "list")
	require.NoError(t, err)
	require.Equal(t, "|||/selected|/registry|--kube-context target --namespace install list", string(got))
}
