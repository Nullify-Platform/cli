//go:build !windows

package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/selfupdate"
	"github.com/stretchr/testify/require"
)

// releaseSignature accepts the signature "signed" only. The real signature
// check is tested in internal/selfupdate.
type releaseSignature struct{}

func (releaseSignature) Verify(_ context.Context, _, bundleJSON []byte) error {
	if string(bundleJSON) != "signed" {
		return selfupdate.ErrSignature
	}
	return nil
}

func releaseArchive(t *testing.T) []byte {
	const binary = "#!/bin/sh\necho 'nullify version 1.3.0'\n"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "nullify", Mode: 0o755, Size: int64(len(binary)), Typeflag: tar.TypeReg}))
	_, err := tw.Write([]byte(binary))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestBackgroundUpdateNotice(t *testing.T) {
	archive := releaseArchive(t)
	sum := sha256.Sum256(archive)
	checksums := hex.EncodeToString(sum[:]) + "  nullify_linux_amd64.tar.gz\n"

	tests := []struct {
		name       string
		latest     string
		signature  string
		current    string
		denyDir    os.FileMode
		exeErr     error
		wantKey    string
		wantNotice string
		wantBinary string
	}{
		{name: "up to date", latest: `{"tag_name":"v1.3.0"}`, signature: "signed", current: "1.3.0", wantBinary: "old"},
		{name: "newer than the latest release", latest: `{"tag_name":"v1.3.0"}`, signature: "signed", current: "1.4.0", wantBinary: "old"},
		{
			name: "updates to a newer release", latest: `{"tag_name":"v1.3.0"}`, signature: "signed", current: "1.2.3",
			wantKey: "updated:v1.3.0", wantNotice: "Nullify CLI updated from 1.2.3 to 1.3.0.", wantBinary: "#!/bin/sh\necho 'nullify version 1.3.0'\n",
		},
		{
			name: "release check fails", latest: `not json`, signature: "signed", current: "1.2.3",
			wantKey: "check-failed", wantNotice: "Nullify CLI could not check for updates: read the latest release: invalid character 'o' in literal null (expecting 'u'). Run 'nullify update' to try again, or set NULLIFY_DISABLE_AUTOUPDATE=1 to turn automatic updates off.", wantBinary: "old",
		},
		{
			name: "directory the user cannot write", latest: `{"tag_name":"v1.3.0"}`, signature: "signed", current: "1.2.3", denyDir: 0o222,
			wantKey: "cannot-install:v1.3.0", wantBinary: "old",
		},
		{
			name: "unsigned release", latest: `{"tag_name":"v1.3.0"}`, signature: "forged", current: "1.2.3",
			wantKey: "signature-invalid:v1.3.0", wantNotice: "Nullify CLI did not update to 1.3.0: release signature is not valid. Report this to Nullify.", wantBinary: "old",
		},
		{
			name: "binary not found", latest: `{"tag_name":"v1.3.0"}`, signature: "signed", current: "1.2.3", exeErr: errors.New("no /proc"),
			wantKey: "install-failed:v1.3.0", wantNotice: "Nullify CLI could not update to 1.3.0: find the nullify binary: no /proc. Run 'nullify update' to try again, or set NULLIFY_DISABLE_AUTOUPDATE=1 to turn automatic updates off.", wantBinary: "old",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/latest", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tt.latest)) })
			mux.HandleFunc("/download/v1.3.0/checksums.txt", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(checksums)) })
			mux.HandleFunc("/download/v1.3.0/checksums.txt.release.sigstore.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tt.signature)) })
			mux.HandleFunc("/download/v1.3.0/nullify_linux_amd64.tar.gz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) })
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			source := selfupdate.Source{HTTP: srv.Client(), LatestURL: srv.URL + "/latest", DownloadURL: srv.URL + "/download", Verifier: releaseSignature{}}

			dir := t.TempDir()
			exe := filepath.Join(dir, "nullify")
			require.NoError(t, os.WriteFile(exe, []byte("old"), 0o755))
			require.NoError(t, os.Chmod(dir, 0o755&^tt.denyDir))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

			original, err := selfupdate.InspectExecutable(exe)
			require.NoError(t, err)
			key, notice := backgroundUpdateNotice(context.Background(), source, hostUpdateTarget(source, ""), exe, original, tt.exeErr, tt.current, "linux", "amd64")
			require.Equal(t, tt.wantKey, key)
			require.Contains(t, notice, tt.wantNotice)
			require.Equal(t, tt.wantKey == "", notice == "")
			binary, err := os.ReadFile(exe)
			require.NoError(t, err)
			require.Equal(t, tt.wantBinary, string(binary))
		})
	}
}
