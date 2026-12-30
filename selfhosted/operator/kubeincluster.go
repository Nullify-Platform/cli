package operator

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const (
	// inClusterContext is the kubeconfig context of the ServiceAccount of the Pod that runs the CLI.
	inClusterContext = "in-cluster"
	// serviceAccountDir is where Kubernetes mounts the token and the CA certificate of a ServiceAccount.
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
)

// inClusterKubeconfig writes the kubeconfig of the ServiceAccount in accountDir to the home directory and
// returns its path. It returns "" outside a Pod with a ServiceAccount token, and when a kubeconfig exists. The file holds no
// credential: it names the token file, which Kubernetes renews.
func inClusterKubeconfig(accountDir string) (string, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || os.Getenv("KUBECONFIG") != "" {
		return "", nil
	}
	token := filepath.Join(accountDir, "token")
	if _, err := os.Stat(token); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the home directory for the kubeconfig of the ServiceAccount: %w", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".kube", "config")); err == nil {
		return "", nil
	}

	config, err := yaml.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Config",
		"clusters": []map[string]any{{"name": inClusterContext, "cluster": map[string]any{
			"server":                "https://" + net.JoinHostPort(host, firstNonEmpty(port, "443")),
			"certificate-authority": filepath.Join(accountDir, "ca.crt"),
		}}},
		"users":           []map[string]any{{"name": inClusterContext, "user": map[string]any{"tokenFile": token}}},
		"contexts":        []map[string]any{{"name": inClusterContext, "context": map[string]any{"cluster": inClusterContext, "user": inClusterContext}}},
		"current-context": inClusterContext,
	})
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, ".nullify", "selfhosted", "in-cluster.kubeconfig")
	if err := replaceFile(path, config); err != nil {
		return "", fmt.Errorf("write the kubeconfig of the ServiceAccount: %w", err)
	}
	return path, nil
}
