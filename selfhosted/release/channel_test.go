package release

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

const testCredential = "install-credential"

// fakeDistribution serves the distribution API and the files that its download links name.
type fakeDistribution struct {
	t        *testing.T
	index    []byte
	indexSig []byte
	entitled []string
	registry string
	// files maps "<version>/<name>" to content.
	files map[string][]byte
	// artifacts maps an artifact to the file names it holds.
	artifacts map[Artifact][]string
	server    *httptest.Server
}

func newFakeDistribution(t *testing.T) *fakeDistribution {
	t.Helper()
	f := &fakeDistribution{t: t, files: map[string][]byte{}, artifacts: map[Artifact][]string{
		ArtifactRelease: {ManifestFile, ManifestSignatureFile},
		ArtifactNotes:   {"RELEASE-NOTES.md"},
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/releases", f.authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"index": base64.StdEncoding.EncodeToString(f.index), "signature": string(f.indexSig),
			"entitled": f.entitled, "registry": f.registry,
		})
	}))
	mux.HandleFunc("POST /v1/downloads", f.authorized(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			License   json.RawMessage `json:"license"`
			Version   string          `json:"version"`
			Artifacts []Artifact      `json:"artifacts"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		require.JSONEq(t, `{"id":"lic-1"}`, string(req.License))

		var downloads []Download
		for _, artifact := range req.Artifacts {
			for _, file := range f.artifacts[artifact] {
				if _, ok := f.files[req.Version+"/"+file]; ok {
					downloads = append(downloads, Download{Name: file, URL: f.server.URL + "/files/" + req.Version + "/" + file})
				}
			}
		}
		writeJSON(w, map[string]any{"downloads": downloads})
	}))
	mux.HandleFunc("POST /v1/registry/token", f.authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, RegistryToken{Registry: f.registry, Username: "user", Password: "pass"})
	}))
	mux.HandleFunc("GET /files/{version}/{name}", func(w http.ResponseWriter, r *http.Request) {
		require.Empty(t, r.Header.Get("Authorization"), "a presigned link gets no credential")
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

func (f *fakeDistribution) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testCredential {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSON(w, map[string]string{"error": "the licence file does not verify"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeDistribution) client(t *testing.T, credential string) *Client {
	t.Helper()
	client, err := NewClient(f.server.URL, Credentials{License: json.RawMessage(`{"id":"lic-1"}`), Credential: credential}, f.server.Client())
	require.NoError(t, err)
	return client
}

// pushChart pushes a Helm chart artifact with archive to the in-memory registry and returns its digest.
func pushChart(t *testing.T, host string, archive []byte) string {
	t.Helper()
	image, err := mutate.Append(empty.Image, mutate.Addendum{Layer: static.NewLayer(archive, HelmChartLayer)})
	require.NoError(t, err)
	image = mutate.MediaType(image, types.OCIManifestSchema1)
	image = mutate.ConfigMediaType(image, "application/vnd.cncf.helm.config.v1+json")

	ref, err := name.ParseReference(host+"/nullify/charts/nullify:1.3.0", name.Insecure)
	require.NoError(t, err)
	require.NoError(t, remote.Write(ref, image))
	digest, err := image.Digest()
	require.NoError(t, err)
	return digest.String()
}

type channelFixture struct {
	signer   signer
	dist     *fakeDistribution
	channel  *Channel
	manifest *Manifest
	archive  []byte
}

// newChannelFixture publishes release 1.3.0 (schema 3, with notes and a chart in a registry) and an index.
func newChannelFixture(t *testing.T) *channelFixture {
	t.Helper()
	s := newSigner(t)
	registryServer := httptest.NewServer(registry.New())
	t.Cleanup(registryServer.Close)
	host := strings.TrimPrefix(registryServer.URL, "http://")

	archive := []byte("chart archive bytes")
	notes := []byte("# 1.3.0\n")
	notesSum := sha256.Sum256(notes)
	m := testManifest(s, "1.3.0", archive)
	m.SchemaVersion = SchemaV3
	m.Upgrade = &Upgrade{MinUpgradeFrom: "1.2.0", RollbackSafeTo: "1.2.0"}
	m.Notes = &File{File: "RELEASE-NOTES.md", SHA256: hex.EncodeToString(notesSum[:])}
	m.CLI = &CLIRequirement{MinVersion: "0.40.0"}
	m.FactsSchema = 1
	m.Registries = Registries{Distribution: "registry.example.com", Replicas: []string{host}}
	m.Chart.Digest = pushChart(t, host, archive)
	raw := mustJSON(t, m)

	dist := newFakeDistribution(t)
	dist.registry = host
	dist.files["1.3.0/"+ManifestFile] = raw
	dist.files["1.3.0/"+ManifestSignatureFile] = s.sign(t, raw)
	dist.files["1.3.0/RELEASE-NOTES.md"] = notes
	dist.index = mustJSON(t, testIndex(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), entry("1.2.0", []byte("old")), entry("1.3.0", raw)))
	dist.indexSig = s.sign(t, dist.index)
	dist.entitled = []string{"1.2.0", "1.3.0"}

	channel := &Channel{
		Client: dist.client(t, testCredential),
		Cache:  NewCache(t.TempDir()),
		Keys:   trust.KeySet{s.key},
		Registry: func(token RegistryToken) Registry {
			r := RegistryFromToken(token)
			r.Insecure = true
			return r
		},
	}
	return &channelFixture{signer: s, dist: dist, channel: channel, manifest: m, archive: archive}
}

func TestChannelDownload(t *testing.T) {
	f := newChannelFixture(t)
	ctx := context.Background()

	got, err := f.channel.Download(ctx, "1.3.0")
	require.NoError(t, err)
	require.Equal(t, f.manifest, got.Manifest)

	chartPath, err := f.channel.FetchChart(ctx, got.Manifest)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(got.Dir, "nullify-1.3.0.tgz"), chartPath)
	archive, err := os.ReadFile(chartPath)
	require.NoError(t, err)
	require.Equal(t, f.archive, archive)

	notes, err := os.ReadFile(filepath.Join(got.Dir, "RELEASE-NOTES.md"))
	require.NoError(t, err)
	require.Equal(t, "# 1.3.0\n", string(notes))

	cached, err := f.channel.Cache.Manifest(f.channel.Keys, time.Now(), "1.3.0")
	require.NoError(t, err)
	require.Equal(t, f.manifest, cached)
}

func TestChannelDownloadRefuses(t *testing.T) {
	tests := []struct {
		name    string
		version string
		change  func(t *testing.T, f *channelFixture)
		wantErr error
	}{
		{
			name: "release.json differs from the index pin", version: "1.3.0",
			change: func(t *testing.T, f *channelFixture) {
				other := *f.manifest
				other.Source.Tag = "other"
				raw := mustJSON(t, &other)
				f.dist.files["1.3.0/"+ManifestFile] = raw
				f.dist.files["1.3.0/"+ManifestSignatureFile] = f.signer.sign(t, raw)
			},
			wantErr: ErrDigestMismatch,
		},
		{
			name: "release.json signed with another key", version: "1.3.0",
			change: func(t *testing.T, f *channelFixture) {
				other := newSigner(t)
				f.dist.files["1.3.0/"+ManifestSignatureFile] = other.sign(t, f.dist.files["1.3.0/"+ManifestFile])
			},
			wantErr: trust.ErrBadSignature,
		},
		{
			name: "index signed with another key", version: "1.3.0",
			change: func(t *testing.T, f *channelFixture) {
				f.dist.indexSig = newSigner(t).sign(t, f.dist.index)
			},
			wantErr: trust.ErrBadSignature,
		},
		{
			name: "version outside the entitlement", version: "1.3.0",
			change: func(_ *testing.T, f *channelFixture) {
				f.dist.entitled = []string{"1.2.0"}
			},
			wantErr: ErrNotEntitled,
		},
		{
			name: "notes differ from the pin", version: "1.3.0",
			change: func(_ *testing.T, f *channelFixture) {
				f.dist.files["1.3.0/RELEASE-NOTES.md"] = []byte("changed")
			},
			wantErr: ErrDigestMismatch,
		},
		{
			name: "replayed older index", version: "1.3.0",
			change: func(t *testing.T, f *channelFixture) {
				newer := mustJSON(t, testIndex(time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC), entry("1.4.0", []byte("new"))))
				_, err := f.channel.Cache.StoreIndex(f.channel.Keys, time.Now(), newer, f.signer.sign(t, newer))
				require.NoError(t, err)
			},
			wantErr: ErrIndexReplayed,
		},
		{
			name: "wrong credential", version: "1.3.0",
			change: func(t *testing.T, f *channelFixture) {
				f.channel.Client = f.dist.client(t, "stolen")
			},
			wantErr: ErrUnauthorized,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newChannelFixture(t)
			tt.change(t, f)

			_, err := f.channel.Download(context.Background(), tt.version)
			require.ErrorIs(t, err, tt.wantErr)

			_, err = f.channel.Cache.ReadFile(tt.version, ManifestFile)
			require.ErrorIs(t, err, ErrNotCached)
		})
	}
}

func TestFetchChartRefusesArchiveMismatch(t *testing.T) {
	f := newChannelFixture(t)
	m := *f.manifest
	m.Chart.ArchiveSHA256 = hex.EncodeToString(make([]byte, 32))

	_, err := f.channel.FetchChart(context.Background(), &m)
	require.ErrorIs(t, err, ErrDigestMismatch)
}

func TestFetchChartRefusesARegistryThatTheReleaseDoesNotName(t *testing.T) {
	f := newChannelFixture(t)
	m := *f.manifest
	m.Registries.Replicas = nil

	_, chartErr := f.channel.FetchChart(t.Context(), &m)
	_, sourceErr := f.channel.SourceRegistry(t.Context(), &m)

	require.ErrorIs(t, chartErr, ErrOtherRegistry)
	require.ErrorIs(t, sourceErr, ErrOtherRegistry)
}

func TestFetchPinned(t *testing.T) {
	sbom := []byte("sbom archive")
	tests := []struct {
		name    string
		served  map[string][]byte
		wantErr error
	}{
		{name: "valid", served: map[string][]byte{"1.3.0/sbom.tar.gz": sbom}},
		{name: "other content", served: map[string][]byte{"1.3.0/sbom.tar.gz": []byte("other")}, wantErr: ErrDigestMismatch},
		{name: "not served", wantErr: ErrNotPublished},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newChannelFixture(t)
			f.dist.artifacts[ArtifactSBOM] = []string{"sbom.tar.gz"}
			maps.Copy(f.dist.files, tt.served)

			_, err := f.channel.FetchPinned(t.Context(), f.manifest, ArtifactSBOM, File{File: "sbom.tar.gz", SHA256: sha256Hex(sbom)})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestFetchChartRefusesUnknownDigest(t *testing.T) {
	f := newChannelFixture(t)
	m := *f.manifest
	m.Chart.Digest = "sha256:" + strings.Repeat("ab", 32)

	_, err := f.channel.FetchChart(context.Background(), &m)
	require.Error(t, err)
	_, err = f.channel.Cache.ReadFile("1.3.0", ChartArchiveName("1.3.0"))
	require.ErrorIs(t, err, ErrNotCached)
}

func TestDownloadBundle(t *testing.T) {
	bundle := []byte("offline bundle bytes")
	sum := sha256.Sum256(bundle)

	tests := []struct {
		name    string
		sumFile string
		served  []byte
		sig     func(s signer, t *testing.T) []byte
		wantErr error
	}{
		{name: "valid", sumFile: fmt.Sprintf("%x  nullify-1.3.0-offline-arm64.tar\n", sum), sig: func(s signer, t *testing.T) []byte { return s.sign(t, bundle) }},
		{name: "sha256 mismatch", sumFile: fmt.Sprintf("%x  nullify-1.3.0-offline-arm64.tar\n", sum), served: []byte("offline bundle bytez"), sig: func(s signer, t *testing.T) []byte { return s.sign(t, bundle) }, wantErr: ErrDigestMismatch},
		{name: "sha256 file without a signature", sumFile: fmt.Sprintf("%x  nullify-1.3.0-offline-arm64.tar\n", make([]byte, 32)), sig: func(s signer, t *testing.T) []byte { return s.sign(t, bundle) }, wantErr: trust.ErrBadSignature},
		{name: "signature of another key", sumFile: fmt.Sprintf("%x  nullify-1.3.0-offline-arm64.tar\n", sum), sig: func(_ signer, t *testing.T) []byte { return newSigner(t).sign(t, bundle) }, wantErr: trust.ErrBadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newChannelFixture(t)
			name := "nullify-1.3.0-offline-arm64.tar"
			f.dist.artifacts[ArtifactBundle] = []string{name, name + ".sha256", name + ".sig"}
			f.dist.files["1.3.0/"+name] = bundle
			if tt.served != nil {
				f.dist.files["1.3.0/"+name] = tt.served
			}
			f.dist.files["1.3.0/"+name+".sha256"] = []byte(tt.sumFile)
			f.dist.files["1.3.0/"+name+".sig"] = tt.sig(f.signer, t)
			dir := t.TempDir()

			path, err := f.channel.DownloadBundle(context.Background(), "1.3.0", "arm64", dir)
			require.ErrorIs(t, err, tt.wantErr)
			_, statErr := os.Stat(filepath.Join(dir, name))
			if tt.wantErr == nil {
				require.Equal(t, filepath.Join(dir, name), path)
				require.NoError(t, statErr)
			} else {
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
		})
	}
}

func TestDownloadBundleKeepsAFinishedBundle(t *testing.T) {
	bundle := []byte("offline bundle bytes")
	f := newChannelFixture(t)
	name := "nullify-1.3.0-offline-arm64.tar"
	f.dist.artifacts[ArtifactBundle] = []string{name, name + ".sha256", name + ".sig"}
	f.dist.files["1.3.0/"+name] = []byte("a damaged transfer")
	f.dist.files["1.3.0/"+name+".sha256"] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(bundle), name)
	f.dist.files["1.3.0/"+name+".sig"] = f.signer.sign(t, bundle)
	dir := t.TempDir()

	_, err := f.channel.DownloadBundle(t.Context(), "1.3.0", "arm64", dir)
	require.ErrorIs(t, err, ErrDigestMismatch)
	require.FileExists(t, filepath.Join(dir, name+".sha256"), "the small files come before the bundle")
	require.FileExists(t, filepath.Join(dir, name+".sig"))

	require.NoError(t, os.WriteFile(filepath.Join(dir, name), bundle, 0o600))
	path, err := f.channel.DownloadBundle(t.Context(), "1.3.0", "arm64", dir)
	require.NoError(t, err, "the finished bundle is not downloaded again")
	require.Equal(t, filepath.Join(dir, name), path)
}

func TestDownloadBundleNeedsAPublishedArchitecture(t *testing.T) {
	bundle := []byte("offline bundle bytes")
	f := newChannelFixture(t)
	name := "nullify-1.3.0-offline-arm64.tar"
	f.dist.artifacts[ArtifactBundle] = []string{name, name + ".sha256", name + ".sig"}
	f.dist.files["1.3.0/"+name] = bundle
	f.dist.files["1.3.0/"+name+".sha256"] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(bundle), name)
	f.dist.files["1.3.0/"+name+".sig"] = f.signer.sign(t, bundle)
	dir := t.TempDir()

	path, err := f.channel.DownloadBundle(context.Background(), "1.3.0", "arm64", dir)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, name), path)

	for architecture, want := range map[string]error{"": ErrArchitecture, "s390x": ErrArchitecture, "amd64": ErrNotPublished} {
		_, err := f.channel.DownloadBundle(context.Background(), "1.3.0", architecture, dir)
		require.ErrorIs(t, err, want, "architecture %q", architecture)
	}
}

func TestNewClientNeedsHTTPS(t *testing.T) {
	creds := Credentials{License: json.RawMessage(`{}`), Credential: "c"}

	_, err := NewClient("http://distribution.example.com", creds, nil)
	require.Error(t, err)
	_, err = NewClient("", creds, nil)
	require.Error(t, err)
	_, err = NewClient("https://distribution.example.com", Credentials{}, nil)
	require.Error(t, err)
}

func TestTheLicenceGoesToNoRedirectTarget(t *testing.T) {
	var received []string
	target := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = append(received, string(body))
	}))
	t.Cleanup(target.Close)
	service := httptest.NewTLSServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	t.Cleanup(service.Close)
	client, err := NewClient(service.URL, Credentials{License: json.RawMessage(`{"id":"lic-1"}`), Credential: testCredential}, service.Client())
	require.NoError(t, err)

	_, releasesErr := client.Releases(t.Context())
	_, downloadsErr := client.Downloads(t.Context(), "1.0.0", ArtifactRelease)
	_, tokenErr := client.RegistryToken(t.Context())

	require.ErrorContains(t, releasesErr, "HTTP 307")
	require.ErrorContains(t, downloadsErr, "HTTP 307")
	require.ErrorContains(t, tokenErr, "HTTP 307")
	require.Empty(t, received)
}

func TestDownloadBundleFallsBackToV1MultiArch(t *testing.T) {
	bundle := []byte("v1 multi-arch offline bundle bytes")
	f := newChannelFixture(t)
	v1Name := "nullify-1.3.0-offline.tar"
	f.dist.artifacts[ArtifactBundle] = []string{v1Name, v1Name + ".sha256", v1Name + ".sig"}
	f.dist.files["1.3.0/"+v1Name] = bundle
	f.dist.files["1.3.0/"+v1Name+".sha256"] = fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(bundle), v1Name)
	f.dist.files["1.3.0/"+v1Name+".sig"] = f.signer.sign(t, bundle)

	for _, arch := range []string{"", "amd64", "arm64"} {
		t.Run("arch="+arch, func(t *testing.T) {
			dir := t.TempDir()
			path, err := f.channel.DownloadBundle(t.Context(), "1.3.0", arch, dir)
			require.NoError(t, err)
			require.Equal(t, filepath.Join(dir, v1Name), path)
			require.FileExists(t, path)
		})
	}

	_, err := f.channel.DownloadBundle(t.Context(), "1.3.0", "s390x", t.TempDir())
	require.ErrorIs(t, err, ErrArchitecture)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientPrefersRegistryReplicaForRegionalHosts(t *testing.T) {
	tests := []struct {
		baseURL     string
		wantReplica bool
	}{
		{baseURL: "https://distribution.eu.nullify.ai", wantReplica: true},
		{baseURL: "https://distribution.us.nullify.ai", wantReplica: true},
		{baseURL: "https://distribution.au.nullify.ai", wantReplica: false},
		{baseURL: "https://distribution.example.com", wantReplica: false},
	}
	for _, tt := range tests {
		t.Run(tt.baseURL, func(t *testing.T) {
			var bodies map[string]map[string]any
			bodies = map[string]map[string]any{}
			httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var body map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				bodies[r.URL.Path] = body
				payload := `{"registry":"reg.example","username":"u","password":"p"}`
				if r.URL.Path == "/v1/releases" {
					payload = `{"index":"` + base64.StdEncoding.EncodeToString([]byte(`{}`)) + `","signature":"sig"}`
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(payload)),
				}, nil
			})}
			client, err := NewClient(tt.baseURL, Credentials{License: json.RawMessage(`{"id":"lic-1"}`), Credential: testCredential}, httpClient)
			require.NoError(t, err)

			_, err = client.Releases(t.Context())
			require.NoError(t, err)
			_, err = client.RegistryToken(t.Context())
			require.NoError(t, err)

			for _, path := range []string{"/v1/releases", registryTokenPath} {
				if tt.wantReplica {
					require.Equal(t, true, bodies[path]["registry_replica"], path)
				} else {
					_, exists := bodies[path]["registry_replica"]
					require.False(t, exists, path)
				}
			}
		})
	}
}
