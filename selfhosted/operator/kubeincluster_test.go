package operator

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestInClusterKubeconfig(t *testing.T) {
	tests := []struct {
		name       string
		host       string
		kubeconfig string
		token      string
		homeConfig string
		want       string
	}{
		{name: "Pod with a ServiceAccount", host: "10.0.0.1", token: "token", want: "https://10.0.0.1:6443"},
		{name: "IPv6 cluster", host: "fd00::1", token: "token", want: "https://[fd00::1]:6443"},
		{name: "Pod without a token", host: "10.0.0.1", token: "other"},
		{name: "not a Pod", token: "token"},
		{name: "KUBECONFIG wins", host: "10.0.0.1", token: "token", kubeconfig: "/etc/kubeconfig"},
		{name: "the kubeconfig of the home directory wins", host: "10.0.0.1", token: "token", homeConfig: "config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			account, home := t.TempDir(), testHome(t)
			require.NoError(t, os.WriteFile(filepath.Join(account, tt.token), []byte("secret-token"), 0o600))
			require.NoError(t, os.MkdirAll(filepath.Join(home, ".kube", tt.homeConfig), 0o700))
			t.Setenv("KUBERNETES_SERVICE_HOST", tt.host)
			t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
			t.Setenv("KUBECONFIG", tt.kubeconfig)

			path, err := inClusterKubeconfig(account)

			require.NoError(t, err)
			require.Equal(t, tt.want, clusterServer(t, path))
		})
	}
}

// clusterServer returns the API address of the kubeconfig at path, or "" without a path.
func clusterServer(t *testing.T, path string) string {
	t.Helper()
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "secret-token")
	var config struct {
		CurrentContext string `yaml:"current-context"`
		Clusters       []struct {
			Cluster struct {
				Server string `yaml:"server"`
			} `yaml:"cluster"`
		} `yaml:"clusters"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &config))
	require.Equal(t, inClusterContext, config.CurrentContext)
	return config.Clusters[0].Cluster.Server
}
