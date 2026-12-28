package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	offline "github.com/nullify-platform/cli/selfhosted/bundle"
	"github.com/nullify-platform/cli/selfhosted/release"
)

func testInfraArchive(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zipped := gzip.NewWriter(&buf)
	writer := tar.NewWriter(zipped)
	require.NoError(t, writer.WriteHeader(&tar.Header{Name: "infra/eks/main.tf", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))}))
	_, err := writer.Write([]byte(content))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.NoError(t, zipped.Close())
	return buf.Bytes()
}

// writeOfflineBundle writes the signed offline bundle of version with the files of the fixture.
func (f *releaseFixture) writeOfflineBundle(t *testing.T, version string) string {
	t.Helper()
	top := "nullify-" + version + "-offline-arm64"
	var buf bytes.Buffer
	writer := tar.NewWriter(&buf)
	files := map[string][]byte{
		release.ChartArchiveName(version): f.archive,
		"bundle.json":                     []byte(`{"format":"nullify-offline-bundle/v2","architecture":"arm64"}`),
	}
	for _, name := range []string{release.ManifestFile, release.ManifestSignatureFile, "RELEASE-NOTES.md", infraArchiveName(version), "sbom.tar.gz", "vulnerabilities.json"} {
		if data, ok := f.files[version+"/"+name]; ok {
			files[name] = data
		}
	}
	for name, data := range files {
		require.NoError(t, writer.WriteHeader(&tar.Header{Name: top + "/" + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}))
		_, err := writer.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())

	path := filepath.Join(t.TempDir(), top+".tar")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
	require.NoError(t, os.WriteFile(path+".sha256", []byte(sha256Text(buf.Bytes())+"  "+top+".tar\n"), 0o600))
	require.NoError(t, os.WriteFile(path+".sig", f.signer.sign(t, buf.Bytes()), 0o600))
	return path
}

func TestReleaseDownloadUnpacksTheTerraformModules(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.publishInfra(t, "1.2.0", testInfraArchive(t, "new"))
	licence := writeLicenseFile(t, LicenseClaims{Connectivity: "online"})
	dir := t.TempDir()
	download := func(version string, args ...string) (ReleaseFiles, error) {
		out, _, err := runSelfhosted(t, f.options(), append([]string{"release", "download", version, "--dir", dir, "--license", licence, "--dist-url", f.server.URL, "--output", "json"}, args...)...)
		if err != nil {
			return ReleaseFiles{}, err
		}
		var files ReleaseFiles
		dataOf(t, decodeEnvelope(t, out), &files)
		return files, nil
	}

	old, err := download("1.1.0")
	require.NoError(t, err)
	require.Empty(t, old.Infra)
	require.Contains(t, old.InfraNote, "has no Terraform modules")

	_, err = download("1.2.0", "--no-infra")
	require.NoError(t, err)
	require.NoDirExists(t, filepath.Join(dir, offline.InfraDir))

	files, err := download("1.2.0")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "infra"), files.Infra)
	require.Empty(t, files.InfraNote)
	main, err := os.ReadFile(filepath.Join(files.Infra, "eks", "main.tf"))
	require.NoError(t, err)
	require.Equal(t, "new", string(main))

	require.NoError(t, os.WriteFile(filepath.Join(files.Infra, "eks", "main.tf"), []byte("edited"), 0o600))
	files, err = download("1.2.0")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "infra-1.2.0"), files.Infra)
	require.Contains(t, files.InfraNote, "was not changed")

	archive := f.files["1.2.0/"+infraArchiveName("1.2.0")]
	delete(f.files, "1.2.0/"+infraArchiveName("1.2.0"))
	files, err = download("1.2.0")
	require.NoError(t, err)
	require.Contains(t, files.InfraNote, "does not serve")

	f.files["1.2.0/"+infraArchiveName("1.2.0")] = append(archive, 'x')
	_, err = download("1.2.0")
	require.ErrorIs(t, err, release.ErrDigestMismatch)
}

func TestBundleImportUnpacksTheTerraformModules(t *testing.T) {
	testHome(t)
	f := newReleaseFixture(t)
	f.publishInfra(t, "1.2.0", testInfraArchive(t, "new"))
	dir := t.TempDir()

	out, _, err := runSelfhosted(t, f.options(), "bundle", "import", f.writeOfflineBundle(t, "1.2.0"), "--dir", dir, "--output", "json")
	require.NoError(t, err)
	var imported ImportedBundle
	dataOf(t, decodeEnvelope(t, out), &imported)
	require.Equal(t, filepath.Join(dir, "infra"), imported.Infra)
	require.FileExists(t, filepath.Join(imported.Infra, "eks", "main.tf"))

	out, _, err = runSelfhosted(t, f.options(), "bundle", "import", f.writeOfflineBundle(t, "1.1.0"), "--dir", dir)
	require.NoError(t, err)
	require.Contains(t, out, "release 1.1.0 has no Terraform modules")
}
