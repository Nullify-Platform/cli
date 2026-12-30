package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ggcrname "github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

const testCredential = "nlc1_test_credential"

var testNow = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

// releaseSigner signs release files like cosign sign-blob.
type releaseSigner struct {
	private *ecdsa.PrivateKey
	key     trust.Key
	pem     string
}

func newReleaseSigner(t *testing.T) releaseSigner {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	key := trust.Key{PublicKey: &private.PublicKey, Purpose: trust.PurposeRelease, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(der))}
	return releaseSigner{private: private, key: key, pem: text}
}

func (s releaseSigner) sign(t *testing.T, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	sig, err := ecdsa.SignASN1(rand.Reader, s.private, sum[:])
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(sig))
}

func sha256Text(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// testReleaseManifest returns a schema 3 release.json of version with notes.
func testReleaseManifest(s releaseSigner, version string, archive, notes []byte) *release.Manifest {
	zero := "sha256:" + strings.Repeat("0", 64)
	return &release.Manifest{
		SchemaVersion: release.SchemaV3,
		Version:       version,
		Source:        release.Source{Tag: "k8s-v" + version},
		Registries:    release.Registries{Distribution: "registry.example.com"},
		Chart: release.Chart{
			Reference: "oci://registry.example.com/nullify/charts/nullify", Version: version,
			Digest: zero, ArchiveSHA256: sha256Text(archive),
		},
		Images:      []release.Image{{Name: "api", Digest: zero, Platforms: []string{"linux/amd64"}}},
		Signing:     release.Signing{PublicKey: s.pem, KeyFingerprint: s.key.Fingerprint, Algorithm: release.SigningAlgorithm},
		Upgrade:     &release.Upgrade{MinUpgradeFrom: "1.0.0", RollbackSafeTo: version, RequiredActions: []string{"rotate the " + version + " key"}},
		Notes:       &release.File{File: "RELEASE-NOTES.md", SHA256: sha256Text(notes)},
		CLI:         &release.CLIRequirement{MinVersion: "0.40.0"},
		FactsSchema: 3,
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// testChartArchive returns a chart archive with the catalog, the Jira script and the image of each architecture of
// testReleaseManifest.
func testChartArchive(t *testing.T) []byte {
	t.Helper()
	platforms := `{"sha256:` + strings.Repeat("0", 64) + `":{"amd64":"sha256:` + strings.Repeat("1", 64) + `","arm64":"sha256:` + strings.Repeat("2", 64) + `"}}`
	files := map[string]string{
		"files/image-platforms.json": platforms, "files/catalog.json": string(defaultCatalog),
		"scripts/jira-app.sh":           `mkdir "$2" && cp "$(dirname "$0")"/jira-app/* "$2" && echo "$1" >"$2/host"`,
		"scripts/jira-app/package.json": "{}", "scripts/jira-app/manifest.yml": "app: {}",
	}
	var buf bytes.Buffer
	zipped := gzip.NewWriter(&buf)
	writer := tar.NewWriter(zipped)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		require.NoError(t, writer.WriteHeader(&tar.Header{Name: "nullify/" + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(files[name]))}))
		_, err := writer.Write([]byte(files[name]))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	require.NoError(t, zipped.Close())
	return buf.Bytes()
}

// releaseFixture is a release cache with signed releases, and a fake
// distribution service and registry that serve them.
type releaseFixture struct {
	signer   releaseSigner
	cacheDir string
	index    []byte
	indexSig []byte
	files    map[string][]byte
	entitled []string
	registry string
	server   *httptest.Server
	// requests counts the calls of each route.
	requests map[string]int
	archive  []byte
	// dockerConfig replaces the docker config of the registry login when set.
	dockerConfig string
	// loginRegistry replaces the registry of the registry login when set.
	loginRegistry string
}

// newReleaseFixture publishes releases 1.0.0, 1.1.0 (a security fix) and
// 1.2.0, each with notes and a chart in an in-memory registry.
func newReleaseFixture(t *testing.T) *releaseFixture {
	t.Helper()
	f := &releaseFixture{signer: newReleaseSigner(t), cacheDir: t.TempDir(), files: map[string][]byte{}, requests: map[string]int{}}
	registryServer := httptest.NewServer(registry.New())
	t.Cleanup(registryServer.Close)
	f.registry = strings.TrimPrefix(registryServer.URL, "http://")

	f.archive = testChartArchive(t)
	digest := pushTestChart(t, f.registry, f.archive)
	index := release.Index{SchemaVersion: release.IndexSchemaV1, GeneratedAt: testNow.Add(-time.Hour)}
	for _, version := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		notes := []byte("# " + version + "\n\n- feat: change of " + version + "\n")
		m := testReleaseManifest(f.signer, version, f.archive, notes)
		m.Chart.Digest = digest
		m.Registries.Replicas = []string{f.registry}
		raw := mustJSON(t, m)
		f.files[version+"/"+release.ManifestFile] = raw
		f.files[version+"/"+release.ManifestSignatureFile] = f.signer.sign(t, raw)
		f.files[version+"/RELEASE-NOTES.md"] = notes
		index.Releases = append(index.Releases, release.IndexEntry{
			Version: version, PublishedAt: testNow.Add(-24 * time.Hour), ReleaseJSONSHA256: sha256Text(raw),
			SecurityFix: version == "1.1.0", MinUpgradeFrom: "1.0.0",
		})
	}
	f.index = mustJSON(t, index)
	f.indexSig = f.signer.sign(t, f.index)
	f.entitled = []string{"1.0.0", "1.1.0", "1.2.0"}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/releases", f.authorized("releases", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, map[string]any{"index": base64.StdEncoding.EncodeToString(f.index), "signature": string(f.indexSig), "entitled": f.entitled, "registry": f.registry})
	}))
	mux.HandleFunc("POST /v1/downloads", f.authorized("downloads", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Version   string   `json:"version"`
			Artifacts []string `json:"artifacts"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		var downloads []release.Download
		for _, file := range []string{release.ManifestFile, release.ManifestSignatureFile, "RELEASE-NOTES.md", infraArchiveName(req.Version), "sbom.tar.gz", "vulnerabilities.json"} {
			if _, ok := f.files[req.Version+"/"+file]; ok {
				downloads = append(downloads, release.Download{Name: file, URL: f.server.URL + "/files/" + req.Version + "/" + file})
			}
		}
		writeTestJSON(w, map[string]any{"downloads": downloads})
	}))
	mux.HandleFunc("POST /v1/registry/token", f.authorized("token", func(w http.ResponseWriter, _ *http.Request) {
		login := firstNonEmpty(f.loginRegistry, f.registry)
		config := firstNonEmpty(f.dockerConfig, `{"auths":{"`+login+`":{"auth":"dXNlcjpwYXNz"}}}`)
		writeTestJSON(w, release.RegistryToken{Registry: login, Username: "user", Password: "pass", ExpiresAt: testNow.Add(time.Hour), DockerConfigJSON: config})
	}))
	mux.HandleFunc("GET /files/{version}/{name}", func(w http.ResponseWriter, r *http.Request) {
		data, ok := f.files[r.PathValue("version")+"/"+r.PathValue("name")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	})
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *releaseFixture) authorized(route string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.requests[route]++
		if r.Header.Get("Authorization") != "Bearer "+testCredential {
			w.WriteHeader(http.StatusUnauthorized)
			writeTestJSON(w, map[string]string{"error": "the licence file does not verify"})
			return
		}
		next(w, r)
	}
}

func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// keys returns the key of the fixture for the releases and for the vulnerability data.
func (f *releaseFixture) keys() trust.KeySet {
	vulnData := f.signer.key
	vulnData.Purpose = trust.PurposeVulnData
	return trust.KeySet{f.signer.key, vulnData}
}

// options returns the Options that reach the fixture.
func (f *releaseFixture) options() Options {
	return Options{
		CLIVersion: "0.50.0",
		Distribution: &DistributionOptions{
			HTTPClient: f.server.Client(),
			Keys:       f.keys(),
			Now:        func() time.Time { return testNow },
			CacheDir:   f.cacheDir,
			Registry: func(token release.RegistryToken) release.Registry {
				r := release.RegistryFromToken(token)
				r.Insecure = true
				return r
			},
		},
	}
}

// cacheIndex stores the signed index in the release cache.
func (f *releaseFixture) cacheIndex(t *testing.T) {
	t.Helper()
	_, err := release.NewCache(f.cacheDir).StoreIndex(trust.KeySet{f.signer.key}, testNow, f.index, f.indexSig)
	require.NoError(t, err)
}

// cacheRelease stores release.json, its signature, its notes and the chart
// of version in the release cache.
func (f *releaseFixture) cacheRelease(t *testing.T, version string) {
	t.Helper()
	cache := release.NewCache(f.cacheDir)
	for _, file := range []string{"RELEASE-NOTES.md", release.ManifestSignatureFile, release.ManifestFile} {
		_, err := cache.WriteFile(version, file, f.files[version+"/"+file])
		require.NoError(t, err)
	}
	_, err := cache.WriteFile(version, release.ChartArchiveName(version), f.archive)
	require.NoError(t, err)
}

func infraArchiveName(version string) string {
	return "nullify-infra-" + version + ".tar.gz"
}

// publishInfra signs release.json of version again with the Terraform module archive, and serves the archive.
func (f *releaseFixture) publishInfra(t *testing.T, version string, archive []byte) {
	t.Helper()
	f.editManifest(t, version, func(m *release.Manifest) {
		m.Infra = &release.File{File: infraArchiveName(version), SHA256: sha256Text(archive)}
	})
	f.files[version+"/"+infraArchiveName(version)] = archive
}

// editManifest changes release.json of version, and signs it and the index again.
func (f *releaseFixture) editManifest(t *testing.T, version string, edit func(*release.Manifest)) {
	t.Helper()
	var m release.Manifest
	require.NoError(t, json.Unmarshal(f.files[version+"/"+release.ManifestFile], &m))
	edit(&m)
	raw := mustJSON(t, m)
	f.files[version+"/"+release.ManifestFile] = raw
	f.files[version+"/"+release.ManifestSignatureFile] = f.signer.sign(t, raw)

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

// pushTestChart pushes a Helm chart artifact to the in-memory registry and
// returns its digest.
func pushTestChart(t *testing.T, host string, archive []byte) string {
	t.Helper()
	image, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer(archive, release.HelmChartLayer)})
	require.NoError(t, err)
	image = mutate.MediaType(image, types.OCIManifestSchema1)
	image = mutate.ConfigMediaType(image, "application/vnd.cncf.helm.config.v1+json")
	ref, err := ggcrname.ParseReference(host+"/nullify/charts/nullify:1.2.0", ggcrname.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, image))
	digest, err := image.Digest()
	require.NoError(t, err)
	return digest.String()
}

// writeLicenseFile writes a licence bundle with claims and the test
// credential.
func writeLicenseFile(t *testing.T, claims LicenseClaims) string {
	t.Helper()
	path, _ := licenseBundleFile(t, claims, testCredential)
	return path
}

// testHome gives the test its own home directory for the install profiles.
func testHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("NULLIFY_SELFHOSTED_INSTALL", "")
	t.Setenv("K8S_CONTEXT", "")
	t.Setenv("K8S_NAMESPACE", "")
	t.Setenv("K8S_RELEASE", "")
	return home
}

// runSelfhosted runs the command group with args and returns its standard
// output and error output.
func runSelfhosted(t *testing.T, opts Options, args ...string) (string, string, error) {
	t.Helper()
	cmd := New(opts)
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(t.Context())
	return stdout.String(), stderr.String(), err
}

// decodeEnvelope decodes the single JSON envelope of out.
func decodeEnvelope(t *testing.T, out string) Envelope {
	t.Helper()
	var e Envelope
	require.NoError(t, json.Unmarshal([]byte(out), &e), out)
	require.Equal(t, EnvelopeSchema, e.Schema)
	return e
}

// dataOf decodes the data of an envelope into v.
func dataOf(t *testing.T, e Envelope, v any) {
	t.Helper()
	raw, err := json.Marshal(e.Data)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, v))
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}
