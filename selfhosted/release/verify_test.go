package release

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVerifyBlob(t *testing.T) {
	good := newSigner(t)
	other := newSigner(t)
	blob := []byte(`{"version":"1.2.3"}`)
	sig := good.sign(t, blob)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	expired := good.key
	expired.NotAfter = now.Add(-time.Hour)
	future := good.key
	future.NotBefore = now.Add(time.Hour)

	tampered := append([]byte{}, sig...)
	tampered[10] ^= 'A' ^ 'B'

	tests := []struct {
		name    string
		keys    Keys
		blob    []byte
		sig     []byte
		wantKey string
		wantErr error
	}{
		{name: "valid", keys: Keys{good.key}, blob: blob, sig: sig, wantKey: good.key.Fingerprint},
		{name: "second key verifies", keys: Keys{other.key, good.key}, blob: blob, sig: sig, wantKey: good.key.Fingerprint},
		{name: "tampered blob", keys: Keys{good.key}, blob: []byte(`{"version":"9.9.9"}`), sig: sig, wantErr: ErrBadSignature},
		{name: "tampered signature", keys: Keys{good.key}, blob: blob, sig: tampered, wantErr: ErrBadSignature},
		{name: "wrong key", keys: Keys{other.key}, blob: blob, sig: sig, wantErr: ErrBadSignature},
		{name: "empty signature", keys: Keys{good.key}, blob: blob, sig: []byte("  \n"), wantErr: ErrBadSignature},
		{name: "expired key", keys: Keys{expired}, blob: blob, sig: sig, wantErr: ErrNoTrustedKeys},
		{name: "key not valid yet", keys: Keys{future}, blob: blob, sig: sig, wantErr: ErrNoTrustedKeys},
		{name: "no keys", keys: nil, blob: blob, sig: sig, wantErr: ErrNoTrustedKeys},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := VerifyBlob(tt.keys, now, tt.blob, tt.sig)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantKey, key.Fingerprint)
		})
	}
}

func TestFingerprintIsSHA256OfDER(t *testing.T) {
	s := newSigner(t)
	block, _ := pem.Decode([]byte(s.pem))
	sum := sha256.Sum256(block.Bytes)

	require.Equal(t, hex.EncodeToString(sum[:]), s.key.Fingerprint)
}

func TestParseKeyRefusesOtherKeys(t *testing.T) {
	s := newSigner(t)
	der, err := x509.MarshalPKIXPublicKey(&s.private.PublicKey)
	require.NoError(t, err)
	two := append(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)

	tests := []struct {
		name string
		pem  []byte
	}{
		{name: "two blocks", pem: two},
		{name: "private key block", pem: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})},
		{name: "not pem", pem: []byte("hello")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseKey(tt.pem, time.Time{}, time.Time{})
			require.ErrorIs(t, err, ErrInvalidManifest)
		})
	}
}
