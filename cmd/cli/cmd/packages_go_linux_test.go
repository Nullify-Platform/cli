package cmd

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagedGoAuthenticatesAndStopsOnDenial(t *testing.T) {
	var authenticated atomic.Bool
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, token, ok := r.BasicAuth()
		if !ok || user != "device" || token != "fixture" {
			w.Header().Set("WWW-Authenticate", `Basic realm="Nullify package firewall"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/go/example.invalid/!demo/@v/v1.0.0.info" {
			t.Errorf("unexpected gateway path %s", r.URL.Path)
		}
		authenticated.Store(true)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer gateway.Close()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	ca := filepath.Join(dir, "test.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gateway.Certificate().Raw}), 0o600))
	host := strings.TrimPrefix(gateway.URL, "https://")
	client := filepath.Join(dir, "nullify", "pkgfirewall", "clients", "go")
	require.NoError(t, os.MkdirAll(client, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(client, "netrc"), []byte("machine "+host+" login device password fixture\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.invalid/local\n\ngo 1.24\n"), 0o600))
	env, err := managedClientEnv("go", host, []string{"HOME=" + dir, "SSL_CERT_FILE=" + ca, "PATH=" + os.Getenv("PATH")})
	require.NoError(t, err)
	root, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	require.NoError(t, err)
	goBin := filepath.Join(strings.TrimSpace(string(root)), "bin", "go")
	require.True(t, filepath.IsAbs(goBin))

	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), goBin, args...)
		cmd.Dir = dir
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	selected, err := run("env", "GOPROXY")
	require.NoError(t, err, selected)
	require.Equal(t, gateway.URL+"/go/", strings.TrimSpace(selected))
	out, err := run("mod", "download", "example.invalid/Demo@v1.0.0")
	require.Error(t, err)
	require.True(t, authenticated.Load(), out)
	require.Contains(t, out, "403 Forbidden")
}
