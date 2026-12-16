package trust

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func publicKeyPEM(t *testing.T, public any, headers map[string]string) ([]byte, string) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: headers, Bytes: der}), hex.EncodeToString(sum[:])
}

func TestEmbeddedKeysParse(t *testing.T) {
	keys, err := ParseKeys(releaseKeys)
	require.NoError(t, err)
	_, err = ReleaseKeys()
	if len(keys) == 0 {
		require.ErrorIs(t, err, ErrNoReleaseKeys)
		return
	}
	require.NoError(t, err)
}

// TestReleaseBuildEmbedsAKey fails a release build with no release signing
// key. The release workflow runs it with NULLIFY_REQUIRE_RELEASE_KEY=1 when
// the distribution service serves a release key or the key file holds one, so
// a CLI that cannot verify the published releases is never published. With
// NULLIFY_SERVED_RELEASE_KEY_FINGERPRINT set, the build must embed the key
// that the distribution service serves.
func TestReleaseBuildEmbedsAKey(t *testing.T) {
	if os.Getenv("NULLIFY_REQUIRE_RELEASE_KEY") != "1" {
		t.Skip("set NULLIFY_REQUIRE_RELEASE_KEY=1 to require a release key")
	}
	keys, err := ReleaseKeys()
	require.NoError(t, err, "add the release public key to selfhosted/trust/release-keys.pem")
	require.NotEmpty(t, keys)

	served := os.Getenv("NULLIFY_SERVED_RELEASE_KEY_FINGERPRINT")
	if served == "" {
		return
	}
	fingerprints := make([]string, 0, len(keys))
	for _, key := range keys {
		fingerprints = append(fingerprints, key.Fingerprint)
	}
	require.Contains(t, fingerprints, served, "add the key that GET /v1/release-key serves to selfhosted/trust/release-keys.pem")
}

func TestParseKeys(t *testing.T) {
	first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	old, oldFingerprint := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderNotBefore: "2026-01-01T00:00:00Z", HeaderNotAfter: "2026-07-01T00:00:00Z"})
	current, currentFingerprint := publicKeyPEM(t, &second.PublicKey, map[string]string{HeaderNotBefore: "2026-06-01T00:00:00Z"})
	file := append(append([]byte("comment\n"), old...), current...)

	keys, err := ParseKeys(file)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Equal(t, oldFingerprint, keys[0].Fingerprint)
	require.Equal(t, currentFingerprint, keys[1].Fingerprint)

	for _, tt := range []struct {
		at   string
		want []string
	}{
		{"2026-03-01T00:00:00Z", []string{oldFingerprint}},
		{"2026-06-15T00:00:00Z", []string{oldFingerprint, currentFingerprint}},
		{"2026-12-01T00:00:00Z", []string{currentFingerprint}},
	} {
		at, err := time.Parse(time.RFC3339, tt.at)
		require.NoError(t, err)
		valid, err := keys.ValidAt(at)
		require.NoError(t, err)
		var got []string
		for _, key := range valid {
			got = append(got, key.Fingerprint)
		}
		require.Equal(t, tt.want, got, tt.at)
	}
	_, err = keys.ValidAt(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	require.ErrorIs(t, err, ErrNoValidKey)

	key, ok := keys.ByFingerprint(currentFingerprint)
	require.True(t, ok)
	require.True(t, key.PublicKey.Equal(&second.PublicKey))

	noStart, _ := publicKeyPEM(t, &first.PublicKey, nil)
	wrongCurve, _ := publicKeyPEM(t, &p384.PublicKey, map[string]string{HeaderNotBefore: "2026-01-01T00:00:00Z"})
	ed, _ := publicKeyPEM(t, edPublic, map[string]string{HeaderNotBefore: "2026-01-01T00:00:00Z"})
	backwards, _ := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderNotBefore: "2026-07-01T00:00:00Z", HeaderNotAfter: "2026-01-01T00:00:00Z"})
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})
	for _, bad := range [][]byte{noStart, wrongCurve, ed, backwards, certificate} {
		_, err := ParseKeys(bad)
		require.ErrorIs(t, err, ErrMalformedKeys)
	}
}
