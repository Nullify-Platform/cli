package trust

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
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
	if len(keys.For(PurposeRelease)) == 0 {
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
	releaseKeys := keys.For(PurposeRelease)
	vulnDataKeys := keys.For(PurposeVulnData)
	require.NotEmpty(t, releaseKeys, "add a Purpose: release public key to selfhosted/trust/release-keys.pem")
	require.NotEmpty(t, vulnDataKeys, "add a Purpose: vuln-data public key to selfhosted/trust/release-keys.pem")

	served := os.Getenv("NULLIFY_SERVED_RELEASE_KEY_FINGERPRINT")
	if served == "" {
		return
	}
	releaseFingerprints := make([]string, 0, len(releaseKeys))
	for _, key := range releaseKeys {
		releaseFingerprints = append(releaseFingerprints, key.Fingerprint)
	}
	require.Contains(t, releaseFingerprints, served, "add the key that GET /v1/release-key serves to selfhosted/trust/release-keys.pem")
	vulnDataFingerprints := make([]string, 0, len(vulnDataKeys))
	for _, key := range vulnDataKeys {
		vulnDataFingerprints = append(vulnDataFingerprints, key.Fingerprint)
	}
	require.Contains(t, vulnDataFingerprints, served, "add a Purpose: vuln-data block for the served key to selfhosted/trust/release-keys.pem")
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

	old, oldFingerprint := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderPurpose: string(PurposeRelease), HeaderNotBefore: "2026-01-01T00:00:00Z", HeaderNotAfter: "2026-07-01T00:00:00Z"})
	current, currentFingerprint := publicKeyPEM(t, &second.PublicKey, map[string]string{HeaderPurpose: string(PurposeVulnData), HeaderNotBefore: "2026-06-01T00:00:00Z"})
	file := append(append([]byte("comment\n"), old...), current...)

	keys, err := ParseKeys(file)
	require.NoError(t, err)
	require.Len(t, keys, 2)
	require.Equal(t, oldFingerprint, keys[0].Fingerprint)
	require.Equal(t, currentFingerprint, keys[1].Fingerprint)

	for _, tt := range []struct {
		at   string
		want []bool
	}{
		{"2025-01-01T00:00:00Z", []bool{false, false}},
		{"2026-03-01T00:00:00Z", []bool{true, false}},
		{"2026-06-15T00:00:00Z", []bool{true, true}},
		{"2026-12-01T00:00:00Z", []bool{false, true}},
	} {
		at, err := time.Parse(time.RFC3339, tt.at)
		require.NoError(t, err)
		require.Equal(t, tt.want, []bool{keys[0].ValidAt(at), keys[1].ValidAt(at)}, tt.at)
	}
	require.True(t, keys[1].PublicKey.Equal(&second.PublicKey))

	require.Equal(t, keys[:1], keys.For(PurposeRelease))
	require.Equal(t, keys[1:], keys.For(PurposeVulnData))

	noPurpose, _ := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderNotBefore: "2026-01-01T00:00:00Z"})
	otherPurpose, _ := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderPurpose: "other", HeaderNotBefore: "2026-01-01T00:00:00Z"})
	noStart, _ := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderPurpose: string(PurposeRelease)})
	wrongCurve, _ := publicKeyPEM(t, &p384.PublicKey, map[string]string{HeaderPurpose: string(PurposeRelease), HeaderNotBefore: "2026-01-01T00:00:00Z"})
	ed, _ := publicKeyPEM(t, edPublic, map[string]string{HeaderPurpose: string(PurposeRelease), HeaderNotBefore: "2026-01-01T00:00:00Z"})
	backwards, _ := publicKeyPEM(t, &first.PublicKey, map[string]string{HeaderPurpose: string(PurposeRelease), HeaderNotBefore: "2026-07-01T00:00:00Z", HeaderNotAfter: "2026-01-01T00:00:00Z"})
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})
	for _, bad := range [][]byte{noPurpose, otherPurpose, noStart, wrongCurve, ed, backwards, certificate} {
		_, err := ParseKeys(bad)
		require.ErrorIs(t, err, ErrMalformedKeys)
	}
}

func newSigner(t *testing.T) (*ecdsa.PrivateKey, Key) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	block, _ := publicKeyPEM(t, &private.PublicKey, map[string]string{HeaderPurpose: string(PurposeRelease), HeaderNotBefore: "2026-01-01T00:00:00Z"})
	keys, err := ParseKeys(block)
	require.NoError(t, err)
	return private, keys[0]
}

// signBlob returns what `cosign sign-blob --output-signature` writes: base64 of the ASN.1 ECDSA signature.
func signBlob(t *testing.T, private *ecdsa.PrivateKey, blob []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(blob)
	sig, err := ecdsa.SignASN1(rand.Reader, private, sum[:])
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(sig))
}

func TestVerifyBlob(t *testing.T) {
	good, goodKey := newSigner(t)
	_, otherKey := newSigner(t)
	blob := []byte(`{"version":"1.2.3"}`)
	sig := signBlob(t, good, blob)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	expired := goodKey
	expired.NotAfter = now.Add(-time.Hour)
	future := goodKey
	future.NotBefore = now.Add(time.Hour)

	tampered := append([]byte{}, sig...)
	tampered[10] ^= 'A' ^ 'B'

	tests := []struct {
		name    string
		keys    KeySet
		blob    []byte
		sig     []byte
		wantKey string
		wantErr error
	}{
		{name: "valid", keys: KeySet{goodKey}, blob: blob, sig: sig, wantKey: goodKey.Fingerprint},
		{name: "second key verifies", keys: KeySet{otherKey, goodKey}, blob: blob, sig: sig, wantKey: goodKey.Fingerprint},
		{name: "tampered blob", keys: KeySet{goodKey}, blob: []byte(`{"version":"9.9.9"}`), sig: sig, wantErr: ErrBadSignature},
		{name: "tampered signature", keys: KeySet{goodKey}, blob: blob, sig: tampered, wantErr: ErrBadSignature},
		{name: "wrong key", keys: KeySet{otherKey}, blob: blob, sig: sig, wantErr: ErrBadSignature},
		{name: "empty signature", keys: KeySet{goodKey}, blob: blob, sig: []byte("  \n"), wantErr: ErrBadSignature},
		{name: "expired key", keys: KeySet{expired}, blob: blob, sig: sig, wantErr: ErrKeyNotValid},
		{name: "key not valid yet", keys: KeySet{future}, blob: blob, sig: sig, wantErr: ErrKeyNotValid},
		{name: "no keys", keys: nil, blob: blob, sig: sig, wantErr: ErrNoTrustedKeys},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := tt.keys.VerifyBlob(tt.blob, tt.sig, now)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantKey, key.Fingerprint)
		})
	}
}
