package operator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The other tests answer the reads with the kubectl program of fakeTools.
func init() {
	readCluster = func(ctx context.Context, args []string) ([]byte, error) {
		return capture(ctx, nil, label("kubectl", verbArgs(args)), "kubectl", args...)
	}
}

const (
	signInLog     = "NULLIFY_TEST_SIGN_IN_LOG"
	signInExpires = "NULLIFY_TEST_SIGN_IN_EXPIRES"
	signInFails   = "NULLIFY_TEST_SIGN_IN_FAILS"
)

// TestSignInProgram is the sign-in program of the kubeconfigs of
// testAPIServer, not a test: the test binary runs itself.
func TestSignInProgram(*testing.T) {
	log := os.Getenv(signInLog)
	if log == "" {
		return
	}
	file, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(3)
	}
	_, _ = fmt.Fprintf(file, "github=%s nullify=%s\n", os.Getenv("GITHUB_TOKEN"), os.Getenv("NULLIFY_TOKEN"))
	_ = file.Close()
	if os.Getenv(signInFails) != "" {
		os.Exit(255)
	}
	fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"test-token","expirationTimestamp":%q}}`, os.Getenv(signInExpires))
	os.Exit(0)
}

// testAPIServer is an API server that accepts a token that ends with test-token and has a namespace, a
// Secret and two Pods.
type testAPIServer struct {
	*httptest.Server
	headers atomic.Pointer[http.Header]
}

func newTestAPIServer(t *testing.T) *testAPIServer {
	t.Helper()
	answers := map[string]string{
		"/version":                       `{"major":"1","minor":"33","gitVersion":"v1.33.1"}`,
		"/api":                           `{"kind":"APIVersions","versions":["v1"]}`,
		"/apis":                          `{"kind":"APIGroupList","apiVersion":"v1","groups":[]}`,
		"/api/v1":                        `{"kind":"APIResourceList","groupVersion":"v1","resources":[{"name":"namespaces","singularName":"namespace","kind":"Namespace","verbs":["get","list"],"shortNames":["ns"]},{"name":"pods","singularName":"pod","namespaced":true,"kind":"Pod","verbs":["get","list"]},{"name":"secrets","singularName":"secret","namespaced":true,"kind":"Secret","verbs":["get","list"]}]}`,
		"/api/v1/namespaces/nullify":     `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"nullify","uid":"u-1"}}`,
		"/api/v1/namespaces/n":           `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"n"}}`,
		"/api/v1/namespaces/n/secrets/s": `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","namespace":"n"},"data":{"k":"dg=="}}`,
		"/api/v1/namespaces/n/pods":      `{"apiVersion":"v1","kind":"PodList","metadata":{},"items":[{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","namespace":"n"}},{"apiVersion":"v1","kind":"Pod","metadata":{"name":"b","namespace":"n"}}]}`,
		"/api/v1/nodes/n1/proxy/stats":   `{"node":"n1"}`,
	}
	s, ended := &testAPIServer{}, make(chan struct{})
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := r.Header.Clone()
		s.headers.Store(&headers)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Warning", `299 - "a warning of the API server"`)
		answer, found := answers[r.URL.Path]
		switch {
		case !strings.HasSuffix(r.Header.Get("Authorization"), "test-token"):
			w.WriteHeader(http.StatusUnauthorized)
			answer = `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}`
		case strings.HasSuffix(r.URL.Path, "/slow"):
			<-ended
		case !found:
			w.WriteHeader(http.StatusNotFound)
			name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			answer = fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"secrets \"%[1]s\" not found","reason":"NotFound","details":{"name":%[1]q,"kind":"secrets"},"code":404}`, name)
		}
		_, _ = io.WriteString(w, answer)
	}))
	s.Config.ErrorLog = nil
	s.StartTLS()
	t.Cleanup(func() {
		close(ended)
		s.Close()
	})
	t.Setenv("KUBECACHEDIR", t.TempDir())
	return s
}

func (s *testAPIServer) ca() string {
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

// writeKubeconfig writes a kubeconfig with the context test and returns its
// path. cluster and user are added to the cluster and the user.
func (s *testAPIServer) writeKubeconfig(t *testing.T, cluster, user map[string]any) string {
	t.Helper()
	cluster["server"] = s.URL
	data, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Config",
		"clusters": []any{map[string]any{"name": "c", "cluster": cluster}},
		"users":    []any{map[string]any{"name": "u", "user": user}},
		"contexts": []any{map[string]any{"name": "test", "context": map[string]any{"cluster": "c", "user": "u", "namespace": "n"}}},
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// signIn is a user with a sign-in program that logs each run to log.
func signIn(log, expires, fails string) map[string]any {
	return map[string]any{"exec": map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "interactiveMode": "Never", "command": os.Args[0], "args": []string{"-test.run=^TestSignInProgram$"},
		"env": []any{map[string]any{"name": signInLog, "value": log}, map[string]any{"name": signInExpires, "value": expires}, map[string]any{"name": signInFails, "value": fails}},
	}}
}

func TestKubectlGetReadsAsKubectl(t *testing.T) {
	s := newTestAPIServer(t)
	config := s.writeKubeconfig(t, map[string]any{"certificate-authority-data": s.ca()}, map[string]any{"token": "test-token"})
	for _, tt := range []struct {
		args    []string
		want    string
		wantErr error
		text    string
	}{
		{args: []string{"get", "namespace", "nullify", "--output", "jsonpath={.metadata.uid}"}, want: "u-1"},
		{args: []string{"--namespace", "n", "get", "secret", "s", "--output=name"}, want: "secret/s\n"},
		{args: []string{"--namespace", "n", "get", "pods", "--output=jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}"}, want: "a\nb\n"},
		{args: []string{"get", "--raw", "/api/v1/nodes/n1/proxy/stats"}, want: `{"node":"n1"}`},
		{args: []string{"--namespace", "n", "get", "secret", "gone", "--ignore-not-found", "-o", "json"}},
		{args: []string{"--namespace", "n", "get", "secret", "gone", "-o", "json"}, wantErr: ErrCommand,
			text: `command failed: kubectl get secret: exit 1: Error from server (NotFound): secrets "gone" not found`},
		{args: []string{"get", "nosuchkind", "x"}, wantErr: ErrCommand,
			text: `command failed: kubectl get nosuchkind: exit 1: error: the server doesn't have a resource type "nosuchkind"`},
		{args: []string{"get", "pods", "--nosuchflag"}, wantErr: ErrCommand, text: "command failed: kubectl get pods: exit 1: error: unknown flag: --nosuchflag"},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			out, err := kubectlGet(t.Context(), append([]string{"--context", "test", "--kubeconfig", config}, tt.args...))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, string(out))
			require.Contains(t, fmt.Sprint(err), tt.text)
		})
	}
}

// TestKubectlGetSignsInOnce counts the runs of the sign-in program of the
// kubeconfig for three reads.
func TestKubectlGetSignsInOnce(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "github-secret")
	t.Setenv("NULLIFY_TOKEN", "nullify-secret")
	for _, tt := range []struct {
		name    string
		expires time.Duration
		fails   string
		signIns int
		wantErr error
	}{
		{name: "a token that is valid", expires: time.Hour, signIns: 1},
		{name: "a token that expired signs in again", expires: -time.Hour, signIns: 3},
		{name: "a sign-in that fails", expires: time.Hour, fails: "yes", signIns: 3, wantErr: ErrSignInExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestAPIServer(t)
			log := filepath.Join(t.TempDir(), "sign-ins")
			config := s.writeKubeconfig(t, map[string]any{"certificate-authority-data": s.ca()}, signIn(log, time.Now().Add(tt.expires).UTC().Format(time.RFC3339), tt.fails))

			for range 3 {
				_, err := kubectlGet(t.Context(), []string{"--context", "test", "--kubeconfig", config, "get", "--raw", "/version"})
				require.ErrorIs(t, err, tt.wantErr)
			}

			runs, err := os.ReadFile(log)
			require.NoError(t, err)
			require.Equal(t, strings.Repeat("github= nullify=\n", tt.signIns), string(runs))
		})
	}
}

// TestKubectlGetHonoursTheKubeconfig covers the settings of a kubeconfig that
// change how a client reaches the API server.
func TestKubectlGetHonoursTheKubeconfig(t *testing.T) {
	s := newTestAPIServer(t)
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		proxied.Add(1)
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(upstream, client); _ = upstream.Close() }()
		go func() { _, _ = io.Copy(client, upstream); _ = client.Close() }()
	}))
	t.Cleanup(proxy.Close)
	idToken := "e30." + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, time.Now().Add(time.Hour).Unix())) + ".test-token"
	token := func() map[string]any { return map[string]any{"token": "test-token"} }
	for _, tt := range []struct {
		name          string
		cluster, user map[string]any
		args          []string
		wantErr       error
		wantUser      string
		wantProxied   bool
	}{
		{name: "own CA", cluster: map[string]any{"certificate-authority-data": s.ca()}, user: token()},
		{name: "a CA that is not known", cluster: map[string]any{}, user: token(), wantErr: ErrClusterUnreachable},
		{name: "an OIDC user", cluster: map[string]any{"certificate-authority-data": s.ca()}, user: map[string]any{"auth-provider": map[string]any{"name": "oidc",
			"config": map[string]any{"idp-issuer-url": "https://idp.example.com", "client-id": "c", "id-token": idToken}}}},
		{name: "impersonation in the kubeconfig", cluster: map[string]any{"certificate-authority-data": s.ca()},
			user: map[string]any{"token": "test-token", "as": "jane"}, wantUser: "jane"},
		{name: "proxy-url", cluster: map[string]any{"certificate-authority-data": s.ca(), "proxy-url": proxy.URL}, user: token(), wantProxied: true},
		{name: "a token that the server refuses", cluster: map[string]any{"certificate-authority-data": s.ca()}, user: map[string]any{"token": "old"}, wantErr: ErrSignInExpired},
		{name: "a context that does not exist", cluster: map[string]any{}, user: token(), args: []string{"--context", "gone"}, wantErr: ErrContextNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := proxied.Load()
			config := s.writeKubeconfig(t, tt.cluster, tt.user)
			s.headers.Store(&http.Header{})

			_, err := kubectlGet(t.Context(), append([]string{"--kubeconfig", config, "--context", "test"}, append(tt.args, "get", "--raw", "/version")...))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantUser, s.headers.Load().Get("Impersonate-User"))
			require.Equal(t, tt.wantProxied, proxied.Load() > before)
		})
	}
}

// TestKubectlGetSignsInOnceForReadsAtTheSameTime starts reads that all need the
// resource list of the server and a credential.
func TestKubectlGetSignsInOnceForReadsAtTheSameTime(t *testing.T) {
	s := newTestAPIServer(t)
	log := filepath.Join(t.TempDir(), "sign-ins")
	config := s.writeKubeconfig(t, map[string]any{"certificate-authority-data": s.ca()}, signIn(log, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), ""))
	errs := make([]error, 8)
	var reads sync.WaitGroup

	for i := range errs {
		reads.Go(func() {
			_, errs[i] = kubectlGet(t.Context(), []string{"--context", "test", "--kubeconfig", config, "--namespace", "n", "get", "pods", "-o", "json"})
		})
	}
	reads.Wait()

	require.NoError(t, errors.Join(errs...))
	runs, err := os.ReadFile(log)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(runs), "\n"))
}

// TestKubectlGetWritesNoLog checks that the errors that the Kubernetes packages
// log do not reach the terminal.
func TestKubectlGetWritesNoLog(t *testing.T) {
	s := newTestAPIServer(t)
	config := s.writeKubeconfig(t, map[string]any{"certificate-authority-data": s.ca()}, map[string]any{"token": "old"})
	terminal, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	require.NoError(t, err)
	saved := os.Stderr
	t.Cleanup(func() {
		os.Stderr = saved
		_ = terminal.Close()
	})
	os.Stderr = terminal

	_, err = kubectlGet(t.Context(), []string{"--context", "test", "--kubeconfig", config, "get", "pods"})

	require.ErrorIs(t, err, ErrSignInExpired)
	written, err := os.ReadFile(terminal.Name())
	require.NoError(t, err)
	require.Empty(t, string(written))
}

func TestKubectlGetEndsWithItsContext(t *testing.T) {
	s := newTestAPIServer(t)
	config := s.writeKubeconfig(t, map[string]any{"certificate-authority-data": s.ca()}, map[string]any{"token": "test-token"})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	_, err := kubectlGet(ctx, []string{"--context", "test", "--kubeconfig", config, "get", "--raw", "/slow"})

	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "command failed: kubectl get: context deadline exceeded")
}

// TestCommandsThatReadInThisProcess checks which commands use readCluster.
func TestCommandsThatReadInThisProcess(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want bool
	}{
		{args: []string{"doctor"}, want: true},
		{args: []string{"health"}, want: true},
		{args: []string{"maintenance", "status"}},
	} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl*version*", out: `{"serverVersion":{"major":"1","minor":"33","gitVersion":"v1.33.1"}}`}})
			saved := readCluster
			t.Cleanup(func() { readCluster = saved })
			var reads atomic.Int32
			readCluster = func(context.Context, []string) ([]byte, error) {
				reads.Add(1)
				return nil, ErrCommand
			}

			_, _, _ = runSelfhosted(t, Options{}, append(tt.args, "--kube-context", "c")...)

			require.Equal(t, tt.want, reads.Load() > 0)
		})
	}
}
