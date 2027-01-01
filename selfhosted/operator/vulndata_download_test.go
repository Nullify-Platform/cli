package operator

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
	"github.com/stretchr/testify/require"
)

// downloadServer returns a client of a distribution service that gives files for every request.
func downloadServer(t *testing.T, files map[string][]byte) *release.Client {
	t.Helper()
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/downloads", func(w http.ResponseWriter, _ *http.Request) {
		var downloads []release.Download
		for name := range files {
			downloads = append(downloads, release.Download{Name: name, URL: server.URL + "/files/" + name})
		}
		writeTestJSON(w, map[string]any{"downloads": downloads})
	})
	mux.HandleFunc("GET /files/{name}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(files[r.PathValue("name")])
	})
	server = httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	client, err := release.NewClient(server.URL, release.Credentials{License: json.RawMessage(`{}`), Credential: testCredential}, server.Client())
	require.NoError(t, err)
	return client
}

// TestDownloadVulnData checks that vulndata download writes the files of a
// bundle under its id only after they verify, and writes nothing when the
// bundle does not match its signed descriptor.
func TestDownloadVulnData(t *testing.T) {
	f := newReleaseFixture(t)
	source := t.TempDir()
	bundlePath := vulnDataTar(t, source, "vdb.tar", map[string]string{"vdb/feeds/osv.db": "osv"})
	content, err := os.ReadFile(bundlePath)
	require.NoError(t, err)
	descriptor := mustJSON(t, VulnDataDescriptor{Format: VulnDataFormat, ID: "vdb-0123456789abcdef", BuiltAt: "2026-12-14T00:00:00Z", SHA256: sha256Text(content)})

	tests := []struct {
		name      string
		bundle    []byte
		wantErr   error
		wantFiles []string
	}{
		{name: "a verified bundle is written under its id", bundle: content,
			wantFiles: []string{"vdb-0123456789abcdef.json", "vdb-0123456789abcdef.json.sig", "vdb-0123456789abcdef.tar", "vdb-0123456789abcdef.tar.sig"}},
		{name: "a bundle that does not match its descriptor writes nothing", bundle: append(append([]byte{}, content...), 'x'),
			wantErr: release.ErrDigestMismatch, wantFiles: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string][]byte{"latest.tar": tt.bundle, "latest.tar.sig": f.signer.sign(t, content), "latest.json": descriptor, "latest.json.sig": f.signer.sign(t, descriptor)}
			client := downloadServer(t, files)
			dir := t.TempDir()
			s := &settings{opts: f.options()}

			_, err := s.downloadVulnData(t.Context(), client, "", dir)

			require.ErrorIs(t, err, tt.wantErr)
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			got := []string{}
			for _, entry := range entries {
				got = append(got, entry.Name())
				info, err := os.Stat(filepath.Join(dir, entry.Name()))
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			}
			require.Equal(t, tt.wantFiles, got)
			if tt.wantErr == nil {
				files["latest.tar"] = []byte("not read")
				_, err = s.downloadVulnData(t.Context(), client, "", dir)
				require.ErrorIs(t, err, ErrOutputExists)
			}
		})
	}
}

// TestDownloadDBSnapshot checks that vulndata download --db-snapshot writes a
// snapshot that vulndata import --db-snapshot accepts, and no file of a
// snapshot that does not match its signed descriptor.
func TestDownloadDBSnapshot(t *testing.T) {
	f := newReleaseFixture(t)
	dump := []byte("PGDMP snapshot")
	const id = "vdbs-0123456789abcdef"
	descriptor := mustJSON(t, DBSnapshotDescriptor{Format: DBSnapshotFormat, ID: id, BuiltAt: "2026-12-14T00:00:00Z",
		SHA256: sha256Text(dump), SizeBytes: int64(len(dump)), SchemaVersion: 20261216015632})

	tests := []struct {
		name    string
		version string
		dump    []byte
		signed  []byte
		wantErr error
	}{
		{name: "verified snapshot", version: "1.3.0", dump: dump, signed: descriptor},
		{name: "changed dump", version: "1.3.0", dump: []byte("PGDMP snapshoT"), signed: descriptor, wantErr: release.ErrDigestMismatch},
		{name: "descriptor with another signature", version: "1.3.0", dump: dump, signed: []byte("other"), wantErr: trust.ErrBadSignature},
		{name: "no release version", dump: dump, signed: descriptor, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := downloadServer(t, map[string][]byte{id + ".dump": tt.dump, id + ".json": descriptor, id + ".json.sig": f.signer.sign(t, tt.signed)})
			dir := t.TempDir()
			s := &settings{opts: f.options()}

			result, err := s.downloadDBSnapshot(t.Context(), client, tt.version, dir)

			require.ErrorIs(t, err, tt.wantErr)
			if tt.wantErr != nil {
				entries, err := os.ReadDir(dir)
				require.NoError(t, err)
				require.Empty(t, entries)
				return
			}
			_, err = verifyDBSnapshot(f.keys(), testNow, result.Descriptor, "vulndb", "")
			require.NoError(t, err)
			_, err = s.downloadDBSnapshot(t.Context(), client, tt.version, dir)
			require.ErrorIs(t, err, ErrOutputExists)
		})
	}
}

func TestReleaseDownloadLicenseExplicitAndClusterFallback(t *testing.T) {
	for _, tt := range []struct {
		name            string
		claims          LicenseClaims
		clusterFallback bool
	}{
		{name: "explicit download licence", claims: LicenseClaims{ID: "lic-dl", Connectivity: "airgapped", Region: "eu"}},
		{name: "cluster licence Secret fallback", claims: LicenseClaims{ID: "lic-cluster", InstallID: "install-1", Connectivity: "online", Region: "eu"}, clusterFallback: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			dir := t.TempDir()
			args := []string{"release", "download", "1.2.0", "--dir", dir, "--no-infra", "--dist-url", f.server.URL, "--output", "json"}
			if tt.clusterFallback {
				raw, err := LicenseBundle{License: licenseDocument(t, tt.claims), Credential: testCredential}.encode()
				require.NoError(t, err)
				fakeTools(t, []response{
					{match: "helm*list*", out: "[]"},
					{match: "kubectl*get secret nullify-license*", out: secretJSON(t, map[string]string{licenseSecretKey: string(raw)})},
				})
				args = append(args, "--kube-context", "test-ctx")
			} else {
				licence := writeLicenseFile(t, tt.claims)
				args = append(args, "--license", licence)
			}

			out, _, err := runSelfhosted(t, f.options(), args...)
			require.NoError(t, err)
			var files ReleaseFiles
			dataOf(t, decodeEnvelope(t, out), &files)
			require.Equal(t, "1.2.0", files.Version)
			require.NotEmpty(t, files.Chart)
		})
	}
}

func TestVulnDataDownloadLicenseExplicitAndClusterFallback(t *testing.T) {
	for _, tt := range []struct {
		name            string
		claims          LicenseClaims
		clusterFallback bool
	}{
		{name: "explicit download licence", claims: LicenseClaims{ID: "lic-dl", Connectivity: "airgapped", Region: "eu"}},
		{name: "cluster licence Secret fallback", claims: LicenseClaims{ID: "lic-cluster", InstallID: "install-1", Connectivity: "online", Region: "eu"}, clusterFallback: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			source := t.TempDir()
			bundlePath := vulnDataTar(t, source, "vdb.tar", map[string]string{"vdb/feeds/osv.db": "osv"})
			content, err := os.ReadFile(bundlePath)
			require.NoError(t, err)
			descriptor := mustJSON(t, VulnDataDescriptor{Format: VulnDataFormat, ID: "vdb-0123456789abcdef", BuiltAt: "2026-12-14T00:00:00Z", SHA256: sha256Text(content)})
			files := map[string][]byte{
				"latest.tar":      content,
				"latest.tar.sig":  f.signer.sign(t, content),
				"latest.json":     descriptor,
				"latest.json.sig": f.signer.sign(t, descriptor),
			}
			var server *httptest.Server
			mux := http.NewServeMux()
			mux.HandleFunc("POST /v1/downloads", func(w http.ResponseWriter, _ *http.Request) {
				var downloads []release.Download
				for name := range files {
					downloads = append(downloads, release.Download{Name: name, URL: server.URL + "/files/" + name})
				}
				writeTestJSON(w, map[string]any{"downloads": downloads})
			})
			mux.HandleFunc("GET /files/{name}", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(files[r.PathValue("name")])
			})
			server = httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)

			opts := f.options()
			opts.Distribution.HTTPClient = server.Client()
			dir := t.TempDir()
			args := []string{"vulndata", "download", "--dir", dir, "--dist-url", server.URL, "--output", "json"}
			if tt.clusterFallback {
				raw, err := LicenseBundle{License: licenseDocument(t, tt.claims), Credential: testCredential}.encode()
				require.NoError(t, err)
				fakeTools(t, []response{
					{match: "helm*list*", out: "[]"},
					{match: "kubectl*get secret nullify-license*", out: secretJSON(t, map[string]string{licenseSecretKey: string(raw)})},
				})
				args = append(args, "--kube-context", "test-ctx")
			} else {
				licence := writeLicenseFile(t, tt.claims)
				args = append(args, "--license", licence)
			}

			out, _, err := runSelfhosted(t, opts, args...)
			require.NoError(t, err)
			var got VulnDataDownload
			dataOf(t, decodeEnvelope(t, out), &got)
			require.Equal(t, "vdb-0123456789abcdef", got.ID)
			require.FileExists(t, got.Bundle)
		})
	}
}

func TestNormalizeVulnDataVersionPreservesBundleAndSnapshotIDs(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"1.42.0", "1.42.0"},
		{"v1.42.0", "1.42.0"},
		{"v1.42.0-rc.1", "1.42.0-rc.1"},
		{"vdb-0123456789abcdef", "vdb-0123456789abcdef"},
		{"vdbs-0123456789abcdef", "vdbs-0123456789abcdef"},
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, normalizeVulnDataVersion(tt.in), tt.in)
	}
}
