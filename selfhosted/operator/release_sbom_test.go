package operator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// publishSBOM signs release.json of version again with its software bill of materials and scan report.
func (f *releaseFixture) publishSBOM(t *testing.T, version string) {
	t.Helper()
	var m release.Manifest
	require.NoError(t, json.Unmarshal(f.files[version+"/"+release.ManifestFile], &m))
	sbom, report := []byte("sbom archive"), []byte("{}")
	m.SBOM = &release.File{File: "sbom.tar.gz", SHA256: sha256Text(sbom)}
	m.Vulnerabilities = &release.File{File: "vulnerabilities.json", SHA256: sha256Text(report)}
	raw := mustJSON(t, m)
	f.files[version+"/"+release.ManifestFile] = raw
	f.files[version+"/"+release.ManifestSignatureFile] = f.signer.sign(t, raw)
	f.files[version+"/sbom.tar.gz"], f.files[version+"/vulnerabilities.json"] = sbom, report

	var index release.Index
	require.NoError(t, json.Unmarshal(f.index, &index))
	for i := range index.Releases {
		if index.Releases[i].Version == version {
			index.Releases[i].ReleaseJSONSHA256 = sha256Text(raw)
		}
	}
	f.index = mustJSON(t, index)
	f.indexSig = f.signer.sign(t, f.index)
}

func TestReleaseSBOM(t *testing.T) {
	importBundle := func(t *testing.T, f *releaseFixture, _ string) []string {
		return []string{"bundle", "import", f.writeOfflineBundle(t, "1.2.0"), "--no-infra"}
	}
	download := func(_ *testing.T, f *releaseFixture, licence string) []string {
		return []string{"release", "download", "1.2.0", "--no-chart", "--no-infra", "--license", licence, "--dist-url", f.server.URL}
	}
	tests := []struct {
		name          string
		prepare       func(t *testing.T, f *releaseFixture, licence string) []string
		version       string
		wantDownloads int
		wantErr       error
	}{
		{name: "imported bundle", prepare: importBundle, version: "1.2.0"},
		{name: "downloaded release", prepare: download, version: "1.2.0", wantDownloads: 1},
		{name: "release that is not in the cache", prepare: importBundle, version: "1.1.0", wantErr: release.ErrNotCached},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			f := newReleaseFixture(t)
			f.publishSBOM(t, "1.2.0")
			licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})
			_, _, err := runSelfhosted(t, f.options(), tt.prepare(t, f, licence)...)
			require.NoError(t, err)
			before := f.requests["downloads"]
			dir := t.TempDir()

			_, _, err = runSelfhosted(t, f.options(), "release", "sbom", tt.version, "--dir", dir, "--license", licence, "--dist-url", f.server.URL)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantDownloads, f.requests["downloads"]-before)
			for name, want := range map[string]bool{"sbom.tar.gz": tt.wantErr == nil, "vulnerabilities.json": tt.wantErr == nil} {
				_, err := os.Stat(filepath.Join(dir, name))
				require.Equal(t, want, err == nil, name)
			}
		})
	}
}

func TestReleaseDownloadBundleNeedsTheArchitecture(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	licence := writeLicenseFile(t, LicenseClaims{ID: "lic-1", Region: "eu"})

	_, _, err := runSelfhosted(t, f.options(), "release", "download", "1.2.0", "--bundle", "--license", licence, "--dist-url", f.server.URL)

	require.ErrorIs(t, err, release.ErrArchitecture)
	require.Empty(t, f.requests, "the check comes before the download")
}
