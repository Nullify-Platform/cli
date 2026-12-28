package toolchain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/stretchr/testify/require"
)

type testCatalog struct {
	m          *Manager
	policy     Policy
	catalog    catalog
	signingKey ed25519.PrivateKey
	data       map[string]string
	redirect   bool
}

func testManager(t *testing.T) *testCatalog {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	f := &testCatalog{
		policy:     Policy{Mode: "locked", Tools: []Rule{{Name: "uv", Versions: []string{"1.x"}, DefaultVersion: "1.0.0"}}},
		signingKey: private,
		catalog:    catalog{Gateway: "tenant.pkg.example", SchemaVersion: 1, IssuedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour)},
		data:       map[string]string{},
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/catalog":
			payload, _ := json.Marshal(f.catalog)
			_ = json.NewEncoder(w).Encode(envelope{Payload: payload, Signature: ed25519.Sign(f.signingKey, payload)})
		case f.redirect:
			http.Redirect(w, r, "/redirect", http.StatusFound)
		default:
			_, _ = w.Write([]byte(f.data[r.URL.Path]))
		}
	}))
	t.Cleanup(server.Close)
	header := "\x7fELF"
	switch runtime.GOOS {
	case "windows":
		header = "MZ00"
	case "darwin":
		header = "\xcf\xfa\xed\xfe"
	}
	for _, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		b := header + "fixture " + v
		f.data["/"+v] = b
		f.catalog.Artifacts = append(f.catalog.Artifacts, artifact{Name: "uv", Version: v, OS: runtime.GOOS, Arch: runtime.GOARCH, URL: server.URL + "/" + v, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(b))), Size: int64(len(b))})
	}
	f.m, err = New(managed.Guardrails{ManagedTools: true, PackageGateway: f.catalog.Gateway, ToolCatalog: server.URL + "/catalog", ToolDirectory: t.TempDir(), ToolCatalogKey: base64.StdEncoding.EncodeToString(public)})
	require.NoError(t, err)
	f.m.client.Transport = server.Client().Transport
	f.m.fetch = func(context.Context, string) (Response, error) {
		return Response{Revision: 1, ManagedTools: f.policy}, nil
	}
	f.m.checkDirectory = func(path string) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return managed.ErrUnsafe
		}
		return nil
	}
	f.m.checkExecutable = func(path string) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return managed.ErrUnsafe
		}
		return nil
	}
	return f
}

func TestDownloadsUseTheTransportOfTheCLI(t *testing.T) {
	catalogue := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(catalogue.Close)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: catalogue.Certificate().Raw}), 0600))
	var proxied []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = append(proxied, r.Method+" "+r.Host)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)

	for _, tt := range []struct {
		name    string
		prepare func(*http.Transport) error
		address string
		want    string
	}{
		{"private certificate authority", func(*http.Transport) error { return client.TrustCABundle(bundle) }, catalogue.URL, ""},
		{"unknown certificate authority", func(*http.Transport) error { return nil }, catalogue.URL, "certificate"},
		{"proxy", func(tr *http.Transport) error { tr.Proxy = http.ProxyURL(proxyURL); return nil }, "https://tools.example.com/catalog", "Forbidden"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			original := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = original })
			transport := original.(*http.Transport).Clone()
			http.DefaultTransport = transport
			require.NoError(t, tt.prepare(transport))
			m := &Manager{client: newHTTPClient()}

			_, err := m.get(t.Context(), tt.address, maxCatalog)

			require.Contains(t, fmt.Sprint(err), tt.want)
			require.Equal(t, tt.want == "", err == nil, "%v", err)
		})
	}
	require.Equal(t, []string{"CONNECT tools.example.com:443"}, proxied)
}

func TestManagedToolLifecycle(t *testing.T) {
	f := testManager(t)
	ctx := t.Context()
	project := t.TempDir()
	_, err := f.m.Resolve(ctx, "uv", project)
	require.ErrorIs(t, err, errMissing)
	first, err := f.m.Install(ctx, "uv", "1.0.0")
	require.NoError(t, err)
	require.True(t, first.Installed)
	path, revision, locked, err := f.m.ResolveWithRevision(ctx, "uv", project)
	require.NoError(t, err)
	require.True(t, locked)
	require.Equal(t, int64(1), revision)
	require.Equal(t, first.Path, path)
	require.NoError(t, os.Mkdir(filepath.Join(project, ".git"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(project, pinFile), []byte(`{"uv":"1.1.0"}`), 0600))
	sub := filepath.Join(project, "app")
	require.NoError(t, os.Mkdir(sub, 0700))
	rows, err := f.m.Sync(ctx, sub)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.True(t, rows[0].Installed)
	require.False(t, rows[0].Selected)
	require.True(t, rows[1].Installed && rows[1].Selected)
	selected, err := f.m.Resolve(ctx, "uv", sub)
	require.NoError(t, err)
	require.NotEqual(t, first.Path, selected)
	require.Equal(t, rows[1].Path, selected)
	f.policy.RevokedDigests = []string{f.catalog.Artifacts[1].SHA256}
	_, err = f.m.Resolve(ctx, "uv", sub)
	require.ErrorIs(t, err, errDenied)
	_, err = f.m.Install(ctx, "uv", "2.0.0")
	require.ErrorIs(t, err, errDenied)
}

func TestManagedToolAutomaticInstallRechecksPolicy(t *testing.T) {
	f := testManager(t)
	f.policy.AutomaticInstall = true
	n := 0
	f.m.fetch = func(context.Context, string) (Response, error) {
		n++
		if n == 2 {
			f.policy.RevokedDigests = []string{f.catalog.Artifacts[0].SHA256}
		}
		return Response{Revision: int64(n), ManagedTools: f.policy}, nil
	}
	path, err := f.m.Resolve(t.Context(), "uv", t.TempDir())
	require.ErrorIs(t, err, errDenied)
	require.Empty(t, path)
	_, err = os.Lstat(f.m.destination(f.catalog.Artifacts[0]))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestManagedToolIntegrity(t *testing.T) {
	for name, change := range map[string]func(*testCatalog){
		"invalid signature": func(f *testCatalog) { f.signingKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)) },
		"wrong gateway":     func(f *testCatalog) { f.catalog.Gateway = "other.example" },
		"expired":           func(f *testCatalog) { f.catalog.ExpiresAt = time.Now().Add(-time.Minute) },
		"long validity":     func(f *testCatalog) { f.catalog.ExpiresAt = time.Now().Add(48 * time.Hour) },
		"duplicate":         func(f *testCatalog) { f.catalog.Artifacts = append(f.catalog.Artifacts, f.catalog.Artifacts[0]) },
		"wrong platform":    func(f *testCatalog) { f.catalog.Artifacts[0].Arch = "other" },
		"cross origin":      func(f *testCatalog) { f.catalog.Artifacts[0].URL = "https://other.example/uv" },
		"incorrect size":    func(f *testCatalog) { f.catalog.Artifacts[0].Size-- },
		"wrong digest":      func(f *testCatalog) { f.catalog.Artifacts[0].SHA256 = strings.Repeat("0", 64) },
		"redirect":          func(f *testCatalog) { f.redirect = true },
		"untrusted path":    func(f *testCatalog) { f.m.checkDirectory = func(string) error { return managed.ErrUnsafe } },
		"script": func(f *testCatalog) {
			b := "#!/usr/bin/env sh"
			f.data["/1.0.0"] = b
			f.catalog.Artifacts[0].Size = int64(len(b))
			f.catalog.Artifacts[0].SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(b)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := testManager(t)
			change(f)
			_, err := f.m.Install(t.Context(), "uv", "1.0.0")
			require.Error(t, err)
			_, err = os.Lstat(f.m.destination(f.catalog.Artifacts[0]))
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestManagedToolNoFallback(t *testing.T) {
	f := testManager(t)
	ctx := t.Context()
	dir := t.TempDir()
	status, err := f.m.Install(ctx, "uv", "1.0.0")
	require.NoError(t, err)
	good := filepath.Join(dir, "uv")
	require.NoError(t, os.WriteFile(good, []byte(f.data["/1.0.0"]), 0700))
	t.Setenv("PATH", dir)
	f.m.guard.PackageManagerPaths = map[string]string{"uv": good, "node": good}
	require.NoError(t, os.Chmod(status.Path, 0700))
	require.NoError(t, os.WriteFile(status.Path, []byte("changed"), 0700))
	_, err = f.m.Resolve(ctx, "uv", dir)
	require.ErrorIs(t, err, errIntegrity)
	_, err = f.m.Resolve(ctx, "node", dir)
	require.ErrorIs(t, err, errDenied)
	f.policy.Mode = "managed"
	got, err := f.m.Resolve(ctx, "node", dir)
	require.NoError(t, err)
	require.Equal(t, good, got)
	f.policy.Mode = "existing"
	f.policy.RevokedDigests = []string{f.catalog.Artifacts[0].SHA256}
	_, err = f.m.Resolve(ctx, "node", dir)
	require.ErrorIs(t, err, errRevoked)
	f.m.fetch = func(context.Context, string) (Response, error) { return Response{}, errors.New("offline") }
	_, err = f.m.Resolve(ctx, "node", dir)
	require.ErrorContains(t, err, "offline")
}

func TestProjectToolPins(t *testing.T) {
	dir := t.TempDir()
	for _, data := range []string{`null`, `{} {}`, `{"uv":"1.0.0","uv":"1.1.0"}`, `{"uv":"https://other.example/uv"}`, `{"uv":{"version":"1.0.0"}}`, `{"../uv":"1.0.0"}`, strings.Repeat(" ", 1<<17)} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, pinFile), []byte(data), 0600))
		_, err := projectPins(dir)
		require.ErrorIs(t, err, errPins)
	}
}

func TestMajorInstall(t *testing.T) {
	f := testManager(t)
	row, err := f.m.Install(t.Context(), "uv", "1")
	require.NoError(t, err)
	require.Equal(t, "1.1.0", row.Version)
	f.policy.RevokedDigests = []string{f.catalog.Artifacts[1].SHA256}
	row, err = f.m.Install(t.Context(), "uv", "1.x")
	require.NoError(t, err)
	require.Equal(t, "1.0.0", row.Version)
	_, err = f.m.Install(t.Context(), "uv", "2")
	require.ErrorIs(t, err, errDenied)
}
