package release

import (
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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

type signer struct {
	private *ecdsa.PrivateKey
	key     trust.Key
	pem     string
}

func newSigner(t *testing.T) signer {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	key := trust.Key{PublicKey: &private.PublicKey, Purpose: trust.PurposeRelease, Fingerprint: fmt.Sprintf("%x", sha256.Sum256(der))}
	return signer{private: private, key: key, pem: text}
}

// sign returns what `cosign sign-blob --output-signature` writes: base64 of the ASN.1 ECDSA signature.
func (s signer) sign(t *testing.T, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	sig, err := ecdsa.SignASN1(rand.Reader, s.private, sum[:])
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(sig))
}

func testManifest(s signer, version string, archive []byte) *Manifest {
	sum := sha256.Sum256(archive)
	return &Manifest{
		SchemaVersion: SchemaV2,
		Version:       version,
		Source:        Source{Tag: "k8s-v" + version},
		Registries:    Registries{Distribution: "registry.example.com"},
		Chart: Chart{
			Reference: "oci://registry.example.com/nullify/charts/nullify", Version: version,
			Digest: "sha256:" + hex.EncodeToString(make([]byte, 32)), ArchiveSHA256: hex.EncodeToString(sum[:]),
		},
		Images: []Image{{Name: "api", Digest: "sha256:" + hex.EncodeToString(make([]byte, 32)), Platforms: []string{"linux/amd64"}}},
		ThirdParty: []ThirdParty{
			{Source: "docker.io/library/postgres:16@sha256:" + hex.EncodeToString(make([]byte, 32)), Mirror: "registry.example.com/nullify/third-party/library/postgres:16"},
			{Source: "quay.io/org/tool@sha256:" + hex.EncodeToString(make([]byte, 32)), Mirror: "registry.example.com/nullify/third-party/org/tool"},
		},
		Signing: Signing{PublicKey: s.pem, KeyFingerprint: s.key.Fingerprint, Algorithm: SigningAlgorithm},
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

func testIndex(generated time.Time, entries ...IndexEntry) *Index {
	return &Index{SchemaVersion: IndexSchemaV1, GeneratedAt: generated, Releases: entries}
}

func entry(version string, releaseJSON []byte) IndexEntry {
	sum := sha256.Sum256(releaseJSON)
	return IndexEntry{Version: version, PublishedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), ReleaseJSONSHA256: hex.EncodeToString(sum[:])}
}
