//go:build !windows

package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	goodBinary  = "#!/bin/sh\necho 'nullify version 1.3.0'\n"
	wrongBinary = "#!/bin/sh\necho 'nullify version 1.2.9'\n"
	oldBinary   = "old"
)

func tarGz(t *testing.T, name, body string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, file := range []struct{ name, body string }{{"LICENSE", "license"}, {name, body}} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: file.name, Mode: 0o755, Size: int64(len(file.body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(file.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func zipped(t *testing.T, name, body string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// releaseServer serves assets under /download/<tag>/ and the latest release
// at /latest.
func releaseServer(t *testing.T, latest string, assets map[string][]byte) Source {
	mux := http.NewServeMux()
	mux.HandleFunc("/latest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(latest))
	})
	for name, body := range assets {
		mux.HandleFunc("/download/{tag}/"+name, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return Source{HTTP: srv.Client(), LatestURL: srv.URL + "/latest", DownloadURL: srv.URL + "/download", Verifier: fixtureSigner{}}
}

// fixtureSigner accepts the signature "signed" only. The real signature
// check is in TestSigstoreVerify.
type fixtureSigner struct{}

func (fixtureSigner) Verify(_ context.Context, artifact, bundleJSON []byte) error {
	if !bytes.HasPrefix(artifact, []byte("v1.3.0\n")) || string(bundleJSON) != "signed" {
		return ErrSignature
	}
	return nil
}

func TestInstall(t *testing.T) {
	linuxArchive := tarGz(t, "nullify", goodBinary)
	windowsArchive := zipped(t, "nullify.exe", goodBinary)
	wrongVersion := tarGz(t, "nullify", wrongBinary)
	noBinary := tarGz(t, "README.md", goodBinary)

	tests := []struct {
		name      string
		tag       string
		goos      string
		goarch    string
		assets    map[string][]byte
		denyDir   os.FileMode
		wantErr   error
		wantAfter string
	}{
		{
			name: "replaces the binary with a verified release", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(linuxArchive) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          linuxArchive,
			},
			wantAfter: goodBinary,
		},
		{
			name: "Windows on Arm selects the native zip", tag: "v1.3.0", goos: "windows", goarch: "arm64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(windowsArchive) + "  nullify_windows_arm64.zip\n"),
				"nullify_windows_arm64.zip":           windowsArchive,
			},
			wantAfter: goodBinary,
		},
		{
			name: "signature copied from another release", tag: "v1.4.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(linuxArchive) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          linuxArchive,
			},
			wantErr: ErrSignature, wantAfter: oldBinary,
		},
		{
			name: "archive that does not match its checksum", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(noBinary) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          linuxArchive,
			},
			wantErr: ErrChecksum, wantAfter: oldBinary,
		},
		{
			name: "malformed duplicate checksum for the selected archive", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt": []byte(sha(linuxArchive) + "  nullify_linux_amd64.tar.gz\n" +
					sha(linuxArchive) + "  nullify_linux_amd64.tar.gz extra\n"),
				"nullify_linux_amd64.tar.gz": linuxArchive,
			},
			wantErr: ErrChecksum, wantAfter: oldBinary,
		},
		{
			name: "archive missing from checksums.txt", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(linuxArchive) + "  nullify_darwin_arm64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          linuxArchive,
			},
			wantErr: ErrChecksum, wantAfter: oldBinary,
		},
		{
			name: "archive without the binary", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(noBinary) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          noBinary,
			},
			wantErr: ErrBadRelease, wantAfter: oldBinary,
		},
		{
			name: "binary that reports another version", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(wrongVersion) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          wrongVersion,
			},
			wantErr: ErrBadRelease, wantAfter: oldBinary,
		},
		{
			name: "directory the user cannot write", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("signed"),
				"checksums.txt":                       []byte(sha(linuxArchive) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          linuxArchive,
			},
			denyDir: 0o222, wantErr: ErrNotWritable, wantAfter: oldBinary,
		},
		{
			name: "legacy release with only a raw checksum signature", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.sigstore.json": []byte("signed"),
				"checksums.txt":               []byte(sha(linuxArchive) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":  linuxArchive,
			},
			wantErr: ErrSignature, wantAfter: oldBinary,
		},
		{
			name: "checksums signed by someone else", tag: "v1.3.0", goos: "linux", goarch: "amd64",
			assets: map[string][]byte{
				"checksums.txt.release.sigstore.json": []byte("forged"),
				"checksums.txt":                       []byte(sha(linuxArchive) + "  nullify_linux_amd64.tar.gz\n"),
				"nullify_linux_amd64.tar.gz":          linuxArchive,
			},
			wantErr: ErrSignature, wantAfter: oldBinary,
		},
		{
			name: "platform without a release build", tag: "v1.3.0", goos: "linux", goarch: "386",
			wantErr: ErrNoBuild, wantAfter: oldBinary,
		},
		{
			name: "tag that is not a release", tag: "v1.3.0/../../x", goos: "linux", goarch: "amd64",
			wantErr: ErrBadRelease, wantAfter: oldBinary,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, "nullify")
			require.NoError(t, os.WriteFile(exe, []byte(oldBinary), 0o755))
			require.NoError(t, os.Chmod(dir, 0o755&^tt.denyDir))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

			original, err := InspectExecutable(exe)
			require.NoError(t, err)
			err = releaseServer(t, "", tt.assets).Install(context.Background(), tt.tag, tt.goos, tt.goarch, exe, original)
			require.ErrorIs(t, err, tt.wantErr)

			got, readErr := os.ReadFile(exe)
			require.NoError(t, readErr)
			require.Equal(t, tt.wantAfter, string(got))
			entries, readErr := os.ReadDir(dir)
			require.NoError(t, readErr)
			require.Len(t, entries, 1, "no temporary file is left behind")
		})
	}
}

func TestInstallRejectsChangedDestination(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "nullify")
	require.NoError(t, os.WriteFile(exe, []byte(oldBinary), 0o755))
	original, err := InspectExecutable(exe)
	require.NoError(t, err)

	replacement := filepath.Join(dir, "replacement")
	require.NoError(t, os.WriteFile(replacement, []byte("new target"), 0o755))
	require.NoError(t, os.Rename(replacement, exe))

	source := releaseServer(t, "", nil)
	err = source.Install(context.Background(), "v1.3.0", "linux", "amd64", exe, original)
	require.ErrorIs(t, err, ErrBadRelease)
	data, err := os.ReadFile(exe)
	require.NoError(t, err)
	require.Equal(t, "new target", string(data))
}

func TestLatestTag(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    string
		wantErr error
	}{
		{name: "release", body: `{"tag_name":"v1.3.0"}`, want: "v1.3.0"},
		{name: "marked prerelease", body: `{"tag_name":"v1.3.0","prerelease":true}`, wantErr: ErrBadRelease},
		{name: "draft", body: `{"tag_name":"v1.3.0","draft":true}`, wantErr: ErrBadRelease},
		{name: "release candidate", body: `{"tag_name":"v1.3.0-rc.1"}`, wantErr: ErrBadRelease},
		{name: "tag that is not a release", body: `{"tag_name":"nightly"}`, wantErr: ErrBadRelease},
		{name: "tag that would change the download path", body: `{"tag_name":"v1.3.0/../x"}`, wantErr: ErrBadRelease},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := releaseServer(t, tt.body, nil).LatestTag(context.Background())
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestAssetName(t *testing.T) {
	tests := []struct {
		goos, goarch string
		want         string
		wantErr      error
	}{
		{goos: "darwin", goarch: "arm64", want: "nullify_darwin_arm64.tar.gz"},
		{goos: "linux", goarch: "amd64", want: "nullify_linux_amd64.tar.gz"},
		{goos: "windows", goarch: "amd64", want: "nullify_windows_amd64.zip"},
		{goos: "windows", goarch: "arm64", want: "nullify_windows_arm64.zip"},
		{goos: "linux", goarch: "386", wantErr: ErrNoBuild},
		{goos: "freebsd", goarch: "amd64", wantErr: ErrNoBuild},
	}
	for _, tt := range tests {
		t.Run(tt.goos+"/"+tt.goarch, func(t *testing.T) {
			got, err := AssetName(tt.goos, tt.goarch)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestManaged(t *testing.T) {
	dir := t.TempDir()
	installed := filepath.Join(dir, "nullify")
	link := filepath.Join(dir, "nullify-link")
	require.NoError(t, os.WriteFile(installed, []byte(oldBinary), 0o755))
	require.NoError(t, os.Symlink(installed, link))

	tests := []struct {
		name  string
		exe   string
		args0 string
		want  bool
	}{
		{name: "installer copy", exe: installed, args0: installed, want: false},
		{name: "native package", exe: "/opt/nullify/bin/nullify", args0: "nullify-not-on-path", want: true},
		{name: "started through a symlink", exe: installed, args0: link, want: true},
		{name: "version manager directory", exe: "/home/u/.local/share/mise/installs/nullify/1.3.0/bin/nullify", args0: "nullify-not-on-path", want: true},
		{name: "tagged directory", exe: "/home/u/.local/share/aquaproj-aqua/pkgs/github_release/github.com/Nullify-Platform/cli/v1.3.0/nullify", args0: "nullify-not-on-path", want: true},
		{name: "other version in the path", exe: "/opt/tools/1.2.0/nullify", args0: "nullify-not-on-path", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Managed(tt.exe, "1.3.0", tt.args0))
		})
	}
}
